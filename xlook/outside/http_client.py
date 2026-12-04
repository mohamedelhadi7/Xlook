"""A polite, safe HTTP client for outside mode.

"Polite" matters for two reasons: hammering a site can knock it over (that is
an attack, not a test), and bug-bounty programs ban aggressive scanning. So
this client:

  * asks the Scope guard before EVERY request and refuses out-of-scope hosts;
  * waits between requests (rate limit) and limits how many it makes in total;
  * identifies itself honestly in the User-Agent (no pretending to be a browser);
  * never follows a redirect to an out-of-scope host;
  * only uses GET/HEAD and, in active mode, parameter changes — it never sends
    data-changing methods (POST/PUT/DELETE) on its own.

It uses only the Python standard library (urllib), so there is nothing to
install. TLS certificate problems are recorded as findings, not silently
ignored, but they do not stop the scan.
"""
import gzip
import ssl
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urlparse

from .scope import Scope, ScopeError

UA = "Xlook/0.2 (+security scanner; authorised testing only)"


class Response:
    def __init__(self, url, status, headers, body, elapsed, final_url=None, error=""):
        self.url = url
        self.final_url = final_url or url
        self.status = status
        pairs = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
        self.raw_headers = [(k, v) for k, v in pairs]            # keeps duplicates (e.g. several Set-Cookie)
        self.headers = {k.lower(): v for k, v in pairs}
        self.body = body or ""
        self.elapsed = elapsed
        self.error = error

    @property
    def ok(self):
        return self.status and 200 <= self.status < 400

    def header(self, name, default=""):
        return self.headers.get(name.lower(), default)

    def header_all(self, name):
        """Every value for a header, keeping duplicates (Set-Cookie, etc.)."""
        n = name.lower()
        return [v for k, v in self.raw_headers if k.lower() == n]


class Client:
    def __init__(self, scope, rate=10.0, timeout=10, max_requests=3000, workers=8, verbose=None, audit=None):
        """rate = max requests per SECOND (politeness cap, shared across workers).
        workers = how many requests may be in flight at once (speed).
        max_requests caps the whole scan so it can never run away."""
        self.scope = scope
        self.rate = max(rate, 0.01)
        self.timeout = timeout
        self.max_requests = max_requests
        self.workers = max(1, workers)
        self.count = 0
        self.tls_issues = {}        # host -> message
        self.blocked = 0            # count of 403/429/503 (WAF / rate limiting)
        self.block_note = ""
        self._interval = 1.0 / self.rate if rate else 0.0
        self._next = 0.0
        self._lock = threading.Lock()
        self._log = verbose or (lambda *a: None)
        self.audit = audit

    def _reserve(self):
        """Thread-safe: take one request slot (budget + rate). Returns the time
        to start, or raises if the budget is spent. The slow HTTP happens after
        this returns, so workers still overlap; only the START times are paced."""
        with self._lock:
            if self.count >= self.max_requests:
                raise ScopeError(f"request budget reached ({self.max_requests}); stopping to stay polite")
            self.count += 1
            now = time.monotonic()
            slot = max(now, self._next)
            self._next = slot + self._interval
            return slot

    def get(self, url, method="GET", headers=None, allow_redirect=False, body=None):
        ok, reason = self.scope.allows(url)
        if not ok:
            if self.audit:
                self.audit.record("scope_refused", url=url, reason=reason)
            raise ScopeError(reason)
        slot = self._reserve()
        delay = slot - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        if self.audit:
            self.audit.record("request", method=method, url=url)
        p = urlparse(url)
        ctx = ssl.create_default_context()
        insecure = ssl._create_unverified_context()
        start = time.monotonic()
        data = body.encode() if isinstance(body, str) else body
        for context, record_tls in ((ctx, False), (insecure, True)):
            try:
                req = urllib.request.Request(url, method=method, data=data, headers={"User-Agent": UA,
                                             "Accept": "*/*", "Accept-Encoding": "gzip", **(headers or {})})
                opener = urllib.request.build_opener(_NoRedirect, urllib.request.HTTPSHandler(context=context))
                with opener.open(req, timeout=self.timeout) as r:
                    body = self._read(r)
                    if record_tls:
                        self.tls_issues[p.hostname] = "the TLS certificate failed verification (self-signed, expired or wrong name)"
                    self._note_block(r.status, p.hostname)
                    return Response(url, r.status, list(r.headers.items()), body, time.monotonic() - start, r.geturl())
            except _Redirect as rd:
                return self._handle_redirect(url, rd, start, allow_redirect, headers)
            except ssl.SSLError:
                if not record_tls:
                    continue        # retry once without verification to still read the site
                return Response(url, None, {}, "", time.monotonic() - start, error="tls")
            except urllib.error.HTTPError as e:   # 4xx/5xx are valid answers, not errors
                self._note_block(e.code, p.hostname)
                return Response(url, e.code, list(e.headers.items()) if e.headers else [], self._read(e),
                                time.monotonic() - start)
            except (urllib.error.URLError, TimeoutError, OSError, ValueError) as e:
                return Response(url, None, {}, "", time.monotonic() - start, error=str(e)[:120])
        return Response(url, None, {}, "", time.monotonic() - start, error="unreachable")

    def _handle_redirect(self, url, rd, start, allow_redirect, headers):
        target = rd.location
        if not target:
            return Response(url, rd.status, rd.headers, "", time.monotonic() - start)
        target = urllib.request.urljoin(url, target)
        resp = Response(url, rd.status, rd.headers, "", time.monotonic() - start, final_url=target)
        if allow_redirect:
            ok, _ = self.scope.allows(target)
            if ok:
                return self.get(target, headers=headers, allow_redirect=False)
        return resp

    def _note_block(self, status, host):
        """Watch for WAF / rate-limit responses and slow down when they pile up."""
        if status in (401,):
            return
        if status in (403, 429, 503):
            with self._lock:
                self.blocked += 1
                b = self.blocked
            if b in (10, 50, 200):
                self.block_note = (f"the site returned {b} blocking responses (HTTP {status}); it may have a WAF or rate "
                                   "limiting. Xlook slowed down - lower --rate, or test a smaller scope.")
                self._log("      " + self.block_note)
                with self._lock:          # back off: double the spacing between requests
                    self._interval = min(self._interval * 2 if self._interval else 0.2, 2.0)

    def get_many(self, urls, allow_redirect=False, on_result=None):
        """Fetch many URLs concurrently (still scope-checked and rate-paced).
        Out-of-scope URLs are skipped quietly. Returns the list of Responses."""
        urls = [u for u in urls if self.scope.allows(u)[0]]
        results = []

        def one(u):
            try:
                r = self.get(u, allow_redirect=allow_redirect)
            except ScopeError:
                return None
            if on_result:
                on_result(r)
            return r
        with ThreadPoolExecutor(max_workers=self.workers) as pool:
            for r in pool.map(one, urls):
                if r is not None:
                    results.append(r)
        return results

    @staticmethod
    def _read(r, cap=600_000):
        try:
            raw = r.read(cap)
        except (OSError, EOFError):
            return ""
        if (r.headers.get("Content-Encoding") or "").lower() == "gzip":
            try:
                raw = gzip.decompress(raw)
            except (OSError, EOFError, gzip.BadGzipFile):
                pass
        return raw.decode("utf-8", "ignore")


class _Redirect(Exception):
    def __init__(self, status, location, headers):
        self.status, self.location, self.headers = status, location, headers


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Catch redirects instead of following them, so the scope guard decides."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise _Redirect(code, newurl, list(headers.items()))

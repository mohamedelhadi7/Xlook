"""Optional browser-based client-side engine (DOM analysis).

Xlook's core reads a page's JavaScript as TEXT - it never runs it. A whole class
of modern bugs only appears when the JS actually RUNS in a real browser, above
all DOM-based XSS: the page's own script copies attacker-controlled input - often
`location.hash`, which the server never even sees - into the page as HTML.

This engine drives a real headless Chromium (through Playwright) to:
  * render each page (run its JavaScript) and read the resulting live DOM;
  * test for DOM-based XSS with an inert marker ELEMENT (no script executes);
  * discover links/routes that only exist after the JS has run;
  * scan the rendered HTML for secrets that appear only after rendering.

OPTIONAL. It needs `pip install playwright` and `playwright install chromium`.
Without them Xlook runs exactly as before - the core stays dependency-free.

Still detection-only and scope-locked: every navigation is scope-checked,
off-scope requests are aborted, and it never submits forms, logs in, or clicks
destructive controls. The DOM-XSS probe injects a harmless custom element and
only checks whether that element appears - it does not run any script.
"""
import time
from urllib.parse import urlparse, urlsplit, urlunsplit, parse_qsl, urlencode

from ..findings import finding
from . import secrets_web

try:
    from playwright.sync_api import sync_playwright
    _HAVE = True
except Exception:  # noqa: BLE001
    _HAVE = False

# A custom, non-script element. If it shows up in the DOM, our input was written
# into the page AS HTML (a DOM-XSS sink). The element runs nothing on its own.
MARK = "xlqdommark"
DOM_PROBE = f'"><xlook-dom id="{MARK}">z</xlook-dom>'


def available():
    """True if Playwright and a browser are installed and launchable."""
    if not _HAVE:
        return False
    try:
        with sync_playwright() as p:
            b = p.chromium.launch(args=["--no-sandbox"])
            b.close()
        return True
    except Exception:  # noqa: BLE001
        return False


def install_hint():
    return ("The browser engine needs Playwright. Install it once with:\n"
            "    pip install playwright\n"
            "    python -m playwright install chromium")


def _same_site(a, b):
    return urlparse(a).netloc == urlparse(b).netloc


def _with_hash(url, frag):
    s = urlsplit(url)
    return urlunsplit((s.scheme, s.netloc, s.path or "/", s.query, frag))


def run(scope, seeds, rate=5.0, max_pages=25, log=None):
    """Render in-scope pages and look for client-side bugs. Returns findings."""
    log = log or (lambda *a: None)
    if not _HAVE:
        log("      browser engine: Playwright not installed; skipping (core scan unaffected)")
        return []

    seeds = [u for u in seeds if scope.allows(u)[0]]
    if not seeds:
        return []
    delay = (1.0 / rate) if rate and rate > 0 else 0
    out, seen, queue = [], set(), list(seeds)

    try:
        with sync_playwright() as p:
            browser = p.chromium.launch(args=["--no-sandbox"])
            context = browser.new_context()

            # scope guard: abort any request to a host outside scope
            def _guard(route):
                try:
                    if scope.allows(route.request.url)[0]:
                        route.continue_()
                    else:
                        route.abort()
                except Exception:  # noqa: BLE001
                    route.abort()
            context.route("**/*", _guard)

            page = context.new_page()
            while queue and len(seen) < max_pages:
                url = queue.pop(0)
                base = urlunsplit(urlsplit(url)._replace(fragment=""))
                if base in seen or not scope.allows(url)[0]:
                    continue
                seen.add(base)
                if delay:
                    time.sleep(delay)
                try:
                    page.goto(base, wait_until="networkidle", timeout=15000)
                except Exception:  # noqa: BLE001
                    continue

                out.extend(_check_dom_xss(page, base, scope, log))
                out.extend(_check_rendered_secrets(page, base, log))

                # discover same-site links that exist after JS ran
                try:
                    hrefs = page.eval_on_selector_all(
                        "a[href]", "els => els.map(e => e.href)") or []
                except Exception:  # noqa: BLE001
                    hrefs = []
                for h in hrefs:
                    hb = urlunsplit(urlsplit(h)._replace(fragment=""))
                    if _same_site(hb, base) and hb not in seen and scope.allows(hb)[0]:
                        queue.append(hb)

            browser.close()
    except Exception as e:  # noqa: BLE001
        log(f"      browser engine stopped: {e}")
    return out


def _check_dom_xss(page, url, scope, log):
    """Put the marker in the hash and in each query param; if it becomes a real
    DOM element, client JS wrote our input into the page as HTML."""
    out = []

    # 1) hash vector - the server never receives the fragment, so a hit here is
    #    unambiguously client-side (DOM-based) XSS.
    target = _with_hash(url, DOM_PROBE)
    if _probe_hits(page, target):
        out.append(finding("high", "xss", "DOM-based XSS via the URL fragment (#)",
                          f"At {url}, a value placed after '#' in the URL was written into the page as HTML by the "
                          "site's own JavaScript. The server never sees the fragment, so this is purely client-side "
                          "(DOM-based) XSS: an attacker can run JavaScript in a victim's browser with a crafted link. "
                          "(Detection only - Xlook injected an inert element, not a working script.)",
                          "Write user input with textContent / safe templating, never innerHTML; sanitize before DOM insertion.",
                          target, evidence="injected element appeared in the rendered DOM", confidence="confirmed"))
        log(f"      DOM XSS (hash): {url}")
        return out        # one solid proof per page is enough

    # 2) query-param vector, evaluated in the rendered DOM
    s = urlsplit(url)
    params = parse_qsl(s.query, keep_blank_values=True)
    for i, (k, _) in enumerate(params):
        newq = list(params)
        newq[i] = (k, DOM_PROBE)
        test = urlunsplit((s.scheme, s.netloc, s.path, urlencode(newq), ""))
        if not scope.allows(test)[0]:
            continue
        if _probe_hits(page, test):
            out.append(finding("high", "xss", f"DOM-based XSS via query parameter '{k}'",
                              f"At {url}, the '{k}' value was written into the page as HTML by client-side JavaScript. "
                              "A crafted link can run JavaScript in a victim's browser. (Detection only.)",
                              "Render user input with textContent / safe templating, never innerHTML.",
                              test, evidence="injected element appeared in the rendered DOM", confidence="confirmed"))
            log(f"      DOM XSS (param {k}): {url}")
            break
    return out


def _probe_hits(page, target):
    try:
        page.goto("about:blank")                 # force a full reload: a bare #hash change would not re-run the script
        page.goto(target, wait_until="networkidle", timeout=15000)
        return page.query_selector(f"#{MARK}") is not None
    except Exception:  # noqa: BLE001
        return False


def _check_rendered_secrets(page, url, log):
    out = []
    try:
        html = page.content()
    except Exception:  # noqa: BLE001
        return out
    for name, label, sev, secret in secrets_web.find(html):
        masked = secret[:4] + "..." + secret[-2:] if len(secret) > 8 else "***"
        out.append(finding(sev, "secret", f"{label} exposed (in rendered page)",
                          "A secret appeared in the page only after its JavaScript ran, so a text-only scan would miss "
                          "it. Treat it as exposed to anyone who loads the page.",
                          "Remove the secret from client-side code; move it server-side and rotate it.",
                          url, evidence=f"{name}: {masked}", confidence="likely"))
    return out

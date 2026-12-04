"""Crawler: discover the pages, forms, parameters and scripts of a site.

It starts from the seed URLs, downloads each page, and extracts links to follow
(in scope only), the forms and their fields, the URL parameters, and the
JavaScript files. It stays within a page budget and a depth limit, and only
follows links the Scope guard allows. It reads pages; it never submits forms.

The result is an inventory the checks run against:
    pages   : [Response-like dict]  fetched pages
    forms   : [{action, method, inputs}]
    params  : {url_without_query: set(parameter names)}
    scripts : [url]   JavaScript files
"""
import re
from html.parser import HTMLParser
from urllib.parse import urldefrag, urljoin, urlparse, parse_qs

SKIP_EXT = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".pdf", ".zip", ".gz", ".mp4",
            ".mp3", ".woff", ".woff2", ".ttf", ".eot", ".css", ".dmg", ".exe", ".webm")


class _LinkParser(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links, self.scripts, self.forms = [], [], []
        self._form = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])
        elif tag == "link" and a.get("href") and "stylesheet" not in (a.get("rel") or ""):
            self.links.append(a["href"])
        elif tag == "form":
            self._form = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": []}
        elif tag in ("input", "textarea", "select") and self._form is not None:
            self._form["inputs"].append({"name": a.get("name", ""), "type": a.get("type", "text"),
                                         "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


def extract(base_url, html):
    p = _LinkParser()
    try:
        p.feed(html)
    except Exception:  # noqa: BLE001 - malformed HTML must never crash the scan
        pass
    links = {urldefrag(urljoin(base_url, h))[0] for h in p.links}
    scripts = {urljoin(base_url, s) for s in p.scripts}
    # crude catch of URLs mentioned in inline JavaScript / JSON
    for m in re.finditer(r"""["'](/[A-Za-z0-9_\-./]+\.(?:js|php|json|aspx?|jsp|do|action))["']""", html):
        scripts.add(urljoin(base_url, m.group(1))) if m.group(1).endswith(".js") else links.add(urljoin(base_url, m.group(1)))
    forms = []
    for f in p.forms:
        f["action"] = urljoin(base_url, f["action"] or base_url)
        forms.append(f)
    return links, scripts, forms


def params_of(url):
    q = urlparse(url).query
    return set(parse_qs(q).keys()) if q else set()


def crawl(client, seeds, max_pages=200, max_depth=3, keep_per_template=3, log=None):
    """Breadth-first crawl, one depth level at a time, fetching each level's
    pages CONCURRENTLY (client.get_many) for speed.

    On big sites, many URLs share one 'shape' (/product/1, /product/2, ...). The
    Deduper keeps only `keep_per_template` examples of each shape, so the crawl
    size grows with unique endpoints, not with the number of pages."""
    from .normalize import Deduper
    log = log or (lambda *a: None)
    dedupe = Deduper(keep=keep_per_template)
    seen = set()
    frontier = []
    for u in seeds:
        k = urldefrag(u)[0]
        if k not in seen and client.scope.allows(u)[0]:
            seen.add(k)
            dedupe.offer(u)
            frontier.append(u)
    pages, scripts, forms, params = [], set(), [], {}
    depth = 0
    while frontier and len(pages) < max_pages:
        batch = [u for u in frontier if not urlparse(u).path.lower().endswith(SKIP_EXT)][:max_pages - len(pages)]
        responses = client.get_many(batch, allow_redirect=True)
        next_frontier = []
        for resp in responses:
            if resp.error and resp.status is None:
                continue
            base = urlparse(resp.url)
            params.setdefault(f"{base.scheme}://{base.netloc}{base.path}", set()).update(params_of(resp.url))
            pages.append(resp)
            log(f"      crawl [{len(pages)}] {resp.url} ({resp.status})")
            ctype = resp.header("content-type")
            if ctype and "html" not in ctype:
                continue
            links, scr, frm = extract(resp.final_url, resp.body)
            scripts.update(s for s in scr if client.scope.allows(s)[0])
            for f in frm:
                if client.scope.allows(f["action"])[0]:
                    forms.append(f)
            for link in links:
                if not client.scope.allows(link)[0]:
                    continue
                lb = urlparse(link)
                params.setdefault(f"{lb.scheme}://{lb.netloc}{lb.path}", set()).update(params_of(link))
                lk = urldefrag(link)[0]
                if lk not in seen and depth < max_depth and dedupe.offer(link):
                    seen.add(lk)
                    next_frontier.append(link)
        frontier = next_frontier
        depth += 1
    return {"pages": pages, "scripts": sorted(scripts), "forms": forms,
            "params": {k: sorted(v) for k, v in params.items() if v},
            "templates": dedupe.seen_templates()}

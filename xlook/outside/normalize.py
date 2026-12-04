"""URL normalization - the key to scanning big sites.

A big site has thousands of URLs that are really the SAME page with a different
id: /product/1, /product/2, ... or /user/abc-123/profile. Testing each one wastes
time and requests. Normalization turns a URL into a "template" by replacing the
parts that vary (numbers, UUIDs, hashes, dates) with placeholders:

    /product/14924?ref=99   ->   /product/{num}?ref={n}

Then the crawler keeps only a few examples per template, and active testing tests
each (template, parameter) once instead of thousands of times. The number of
requests grows with the number of UNIQUE endpoints, not the number of pages.
"""
import re
from urllib.parse import urlparse, parse_qsl

NUM = re.compile(r"^\d+$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
HEXHASH = re.compile(r"^[0-9a-f]{16,}$", re.I)
LONGNUM = re.compile(r"^\d{4,}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SLUG_WITH_ID = re.compile(r"^(.*?)-(\d{2,})$")       # my-article-12345


def _seg(seg):
    if NUM.match(seg):
        return "{num}"
    if UUID.match(seg):
        return "{uuid}"
    if DATE.match(seg):
        return "{date}"
    if HEXHASH.match(seg):
        return "{hash}"
    m = SLUG_WITH_ID.match(seg)
    if m:
        return m.group(1) + "-{id}"
    return seg


def _val(value):
    if NUM.match(value):
        return "{n}"
    if UUID.match(value):
        return "{uuid}"
    if HEXHASH.match(value):
        return "{hash}"
    if len(value) > 24:
        return "{long}"
    return value


def template(url, method="GET"):
    """A stable key for the 'shape' of a URL: method + host + normalized path +
    sorted parameter names (values dropped). Two URLs with the same template are
    the same endpoint."""
    p = urlparse(url)
    path = "/".join(_seg(s) for s in p.path.split("/"))
    params = sorted(k for k, _ in parse_qsl(p.query, keep_blank_values=True))
    return f"{method} {p.scheme}://{p.netloc}{path}" + (f"?{'&'.join(params)}" if params else "")


def normalized_url(url):
    """Human-readable normalized form (keeps a sample value shape)."""
    p = urlparse(url)
    path = "/".join(_seg(s) for s in p.path.split("/"))
    q = "&".join(f"{k}={_val(v)}" for k, v in parse_qsl(p.query, keep_blank_values=True))
    return f"{p.scheme}://{p.netloc}{path}" + (f"?{q}" if q else "")


class Deduper:
    """Keeps at most `keep` example URLs per template. `offer(url)` returns True
    if this URL is a new/under-represented template worth processing."""
    def __init__(self, keep=2):
        self.keep = keep
        self.counts = {}

    def offer(self, url, method="GET"):
        key = template(url, method)
        n = self.counts.get(key, 0)
        if n < self.keep:
            self.counts[key] = n + 1
            return True
        return False

    def seen_templates(self):
        return len(self.counts)

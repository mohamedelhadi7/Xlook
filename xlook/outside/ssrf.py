"""SSRF (Server-Side Request Forgery) detection.

SSRF is when you can make the target's SERVER fetch a URL of your choice - e.g.
to reach internal systems or cloud metadata. Confirmed the real way: inject a
URL that points at your own OOB listener and see if the server calls it.

  with --oob : inject the listener's canary URL into every URL-looking parameter
               (and a few headers); a hit confirms SSRF (high, confirmed).
  without    : flag parameters whose name or value looks like a URL as SSRF
               *candidates* to verify by hand (low, not confirmed) - no false
               "confirmed" claims.

Detection only: the canary URL is harmless and carries just a random token;
Xlook never points the target at real internal services.
"""
import uuid
from urllib.parse import urlencode, urlparse, parse_qsl, urlunparse

from ..findings import finding

URL_PARAM_NAMES = {"url", "uri", "link", "src", "source", "dest", "destination", "redirect", "redirect_uri",
                   "next", "data", "reference", "site", "html", "file", "path", "continue", "feed", "host",
                   "port", "to", "out", "image", "img", "load", "page", "fetch", "proxy", "callback", "webhook",
                   "return", "returnurl", "r", "u", "target", "domain", "api", "endpoint", "upload", "import"}
SSRF_HEADERS = ["X-Forwarded-For", "X-Forwarded-Host", "Referer", "True-Client-IP", "X-Real-IP"]


def _set_param(url, name, value):
    p = urlparse(url)
    qs = [(k, value if k == name else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
    return urlunparse(p._replace(query=urlencode(qs)))


def _looks_like_url(name, value):
    low = name.lower()
    return low in URL_PARAM_NAMES or value.startswith(("http://", "https://", "//")) or "." in value and "/" in value


def check_param(client, url, name, value, listener=None):
    if listener is not None:
        token = "xs" + uuid.uuid4().hex[:12]
        r = client.get(_set_param(url, name, listener.url(token)))
        if r is not None and listener.was_hit(token, wait=1.0):
            return finding("high", "misconfiguration", f"SSRF confirmed via '{name}'",
                          f"Setting '{name}' to a URL made the server fetch it (it called Xlook's listener). An attacker can "
                          "point it at internal services or cloud metadata (e.g. 169.254.169.254) to steal credentials.",
                          "Do not fetch user-supplied URLs; if you must, use an allow-list of hosts and block internal ranges.",
                          _set_param(url, name, "http://<your-server>/"), evidence="server called our canary URL",
                          confidence="confirmed")
        return None
    # no OOB: flag as a candidate if it looks URL-related (a lead, not a finding)
    if _looks_like_url(name, value):
        return finding("info", "misconfiguration", f"Possible SSRF: '{name}' takes a URL (verify)",
                      f"The parameter '{name}' looks like it accepts a URL. If the server fetches it, this is SSRF. "
                      "Xlook could not confirm it without an out-of-band listener (run with --oob, or test by hand).",
                      "Point it at a server you control and watch for a request; if it arrives, it is SSRF.",
                      _set_param(url, name, "http://<your-server>/"), evidence="URL-shaped parameter", confidence="possible")
    return None


def check_headers(client, url, listener):
    if listener is None:
        return None
    for h in SSRF_HEADERS:
        token = "xh" + uuid.uuid4().hex[:12]
        r = client.get(url, headers={h: listener.url(token).replace("http://", "")})
        if r is not None and listener.was_hit(token, wait=0.8):
            return finding("high", "misconfiguration", f"SSRF confirmed via the {h} header",
                          f"A URL in the {h} header made the server fetch it (it called Xlook's listener).",
                          "Do not use client headers to build server-side requests; validate against an allow-list.",
                          url, evidence=f"{h} header triggered a callback", confidence="confirmed")
    return None

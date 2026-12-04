"""Session security checks (detection-only).

A pro attacker rarely guesses your password - they steal or guess your *session*.
Xlook checks the things that make that possible, all passively (it just reads the
`Set-Cookie` headers the site already sends):

  * Missing cookie flags on a session cookie:
      - no HttpOnly -> JavaScript can read the cookie, so an XSS bug steals the session;
      - no Secure   -> the cookie is sent over plain HTTP and can be sniffed;
      - no SameSite -> the cookie rides along on cross-site requests (CSRF).
  * Weak / predictable session token - a session id that is short, all digits, or
    low-entropy can be guessed, letting an attacker ride a valid session.

Honest limits (need a real login, which Xlook never does): session fixation and
whether the session id rotates after login stay manual.
"""
import math
import re
from urllib.parse import urlparse

from ..findings import finding

SESSION_NAME = re.compile(r"(session|sess|sid|auth|token|jsessionid|phpsessid|"
                          r"asp\.?net_sessionid|connect\.sid|csrftoken)", re.I)


def _parse_cookie(set_cookie):
    """Return (name, value, attrs_lower_set) from one Set-Cookie header value."""
    parts = [p.strip() for p in set_cookie.split(";")]
    if not parts or "=" not in parts[0]:
        return None
    name, value = parts[0].split("=", 1)
    attrs = {}
    for p in parts[1:]:
        if "=" in p:
            k, v = p.split("=", 1)
            attrs[k.strip().lower()] = v.strip()
        else:
            attrs[p.strip().lower()] = True
    return name.strip(), value.strip(), attrs


def _entropy(s):
    """Shannon entropy per character (bits) - a rough randomness measure."""
    if not s:
        return 0.0
    freq = {c: s.count(c) for c in set(s)}
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in freq.values())


def _weak_token(value):
    """Return a reason string if the session value looks guessable, else ''."""
    v = value.strip('"')
    if len(v) < 16:
        return f"only {len(v)} characters long"
    if v.isdigit():
        return "all digits (sequential/guessable)"
    # total randomness ~= entropy-per-char * length; < 48 bits is weak for a session id
    if _entropy(v) * len(v) < 48:
        return "low randomness (guessable)"
    return ""


def check(client, inventory, log=None):
    log = log or (lambda *a: None)
    out = []
    seen = set()

    # reuse the Set-Cookie headers from pages the crawler already fetched (no extra requests)
    responses = [p for p in inventory.get("pages", [])
                 if hasattr(p, "header_all") and p.header_all("set-cookie")]

    for r in responses:
        over_http = urlparse(r.final_url).scheme == "http"
        for sc in r.header_all("set-cookie"):
            parsed = _parse_cookie(sc)
            if not parsed:
                continue
            name, value, attrs = parsed
            if not SESSION_NAME.search(name) or name in seen:
                continue
            seen.add(name)
            where = r.final_url

            # (cookie flags - HttpOnly/Secure/SameSite - are reported by the passive checks;
            #  here we add what they don't do: judge whether the token itself is guessable.)
            reason = _weak_token(value)
            if reason:
                out.append(finding("high", "misconfiguration",
                                  f"Weak session token '{name}' ({reason})",
                                  "The session identifier looks guessable, so an attacker could predict a valid session "
                                  "and hijack an account without any password. (Detection only.)",
                                  "Use a long, random session id (128+ bits) from a cryptographically secure generator.",
                                  where, evidence=f"{name} value length {len(value)}", confidence="confirmed"))
                log(f"      weak session token: {name} ({reason})")
    return out

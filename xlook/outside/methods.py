"""HTTP method and parameter-pollution checks (detection-only).

HTTP method testing: ask each endpoint (with a safe OPTIONS request) which methods
it allows. Dangerous methods left enabled are real findings:
  * TRACE  -> Cross-Site Tracing (can echo headers/cookies back).
  * PUT / DELETE / PATCH -> possible unauthenticated write or delete.

Xlook only sends OPTIONS and reads the advertised 'Allow' header - it never fires
a real PUT or DELETE, because those change or destroy data. Confirming write
access is the hunter's manual, authorized step.

HTTP Parameter Pollution: send the same parameter twice with two markers and see
whether the app processes both - a lead for filter/validation bypass.
"""
import random
import string
from urllib.parse import urlparse, urlsplit, parse_qsl, urlunsplit, urlencode

from ..findings import finding

RISKY = ["PUT", "DELETE", "PATCH", "TRACE", "CONNECT"]


def _sample(inventory, cap=20):
    urls, seen = [], set()
    for p in inventory.get("pages", []):
        u = urlsplit(getattr(p, "final_url", ""))
        key = f"{u.scheme}://{u.netloc}{u.path}"
        if key not in seen:
            seen.add(key)
            urls.append(getattr(p, "final_url", ""))
        if len(urls) >= cap:
            break
    return urls


def check_methods(client, inventory, log=None):
    """Report risky methods once per host (the Allow header is normally server-wide)."""
    log = log or (lambda *a: None)
    out, done = [], set()      # (origin, kind) already reported
    for url in _sample(inventory):
        if not client.scope.allows(url)[0]:
            continue
        try:
            r = client.get(url, method="OPTIONS")
        except Exception:  # noqa: BLE001
            continue
        if r is None:
            continue
        allow = (r.header("allow") + "," + r.header("access-control-allow-methods")).upper()
        methods = {m.strip() for m in allow.replace(" ", "").split(",") if m.strip()}
        u = urlparse(url)
        origin = f"{u.scheme}://{u.netloc}"
        path = u.path or "/"
        allow_str = ", ".join(sorted(methods))

        if "TRACE" in methods and (origin, "trace") not in done:
            done.add((origin, "trace"))
            out.append(finding("medium", "misconfiguration", "HTTP TRACE method enabled",
                              "The server advertises the TRACE method, which echoes the request back and can be abused "
                              "(Cross-Site Tracing) to read headers or cookies. (Detection only - read from the Allow header.)",
                              "Disable TRACE on the web server.", origin + path,
                              evidence=f"OPTIONS {path} -> Allow: {allow_str}", confidence="confirmed"))
        write = [m for m in ("PUT", "DELETE", "PATCH") if m in methods]
        if write and (origin, "write") not in done:
            done.add((origin, "write"))
            out.append(finding("medium", "misconfiguration", f"Write methods enabled ({', '.join(write)})",
                              f"The server advertises {', '.join(write)} (seen at {path}). If any endpoint does not "
                              "properly authorize them, an attacker may upload, modify or delete content. Xlook did NOT "
                              "send them (they change data) - verify by hand which endpoints accept them without "
                              "authorization. (Detection only.)",
                              "Allow only the methods each endpoint needs; require authorization for writes.",
                              origin + path, evidence=f"OPTIONS {path} -> Allow: {allow_str}", confidence="likely"))
            log(f"      risky methods on {origin}: {', '.join(write)}")
    return out


def _tok():
    return "xp" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(8))


def check_hpp(client, inventory, log=None):
    """Send one parameter twice; flag when the app visibly processes both values."""
    log = log or (lambda *a: None)
    out, seen = [], set()
    for p in inventory.get("pages", []):
        url = getattr(p, "final_url", "")
        s = urlsplit(url)
        params = parse_qsl(s.query)
        if not params:
            continue
        name = params[0][0]
        if (s.path, name) in seen or not client.scope.allows(url)[0]:
            continue
        seen.add((s.path, name))
        a, b = _tok(), _tok()
        one = _rebuild(s, [(name, a)])
        two = _rebuild(s, [(name, a), (name, b)])
        try:
            r1, r2 = client.get(one), client.get(two)
        except Exception:  # noqa: BLE001
            continue
        if not r1 or not r2 or not r2.body:
            continue
        # both markers appear only when the duplicate param is sent -> both values processed
        if a in r2.body and b in r2.body and not (a in (r1.body or "") and b in (r1.body or "")):
            out.append(finding("low", "misconfiguration",
                              f"HTTP parameter pollution in '{name}' ({s.path})",
                              f"Sending '{name}' twice made the app process both values. Depending on how the backend "
                              "picks a value, this can bypass validation or WAF filters, or smuggle an extra value past a "
                              "check. (Detection only.)",
                              "Decide on one value per parameter server-side and reject or normalise duplicates.",
                              url, evidence=f"both {a} and {b} reflected when '{name}' was duplicated", confidence="likely"))
            log(f"      parameter pollution: {name} @ {s.path}")
    return out


def _rebuild(split, pairs):
    return urlunsplit((split.scheme, split.netloc, split.path, urlencode(pairs), ""))

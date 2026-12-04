"""Authentication mapping and a two-account access-control tester.

Part 1 (always): document the authentication surface from pages already fetched -
login, registration, password-reset, logout, any MFA hints, and the session
cookies. This is the map a tester needs; it is reported, not judged.

Part 2 (--cookie-a / --cookie-b): the honest way to test IDOR / broken access
control is with TWO accounts. Give Xlook a session cookie for each. For every
object-reference endpoint it requests the SAME url as account A and as account B
and compares:
  * both get the same object (200, same body) -> candidate: if that object belongs
    to only one account, account B should not see it (possible IDOR).
  * one gets it, the other is blocked (403/redirect) -> access control works.
Xlook still cannot know who OWNS an object, so these stay candidates to confirm -
but with two real accounts they are strong, specific leads, not guesses.
"""
import re
from difflib import SequenceMatcher
from urllib.parse import urlparse

from ..findings import finding
from .access import ID_PARAMS

MFA_HINTS = re.compile(r"two[- ]?factor|2fa|one[- ]?time (?:code|password)|\botp\b|authenticator|verification code|"
                       r"security code|mfa", re.I)
AUTH_PATHS = {
    "login": re.compile(r"/(login|signin|sign-in|auth|session|account/login)(/|$|\?)", re.I),
    "register": re.compile(r"/(register|signup|sign-up|join|create-account)(/|$|\?)", re.I),
    "password reset": re.compile(r"/(reset|forgot|recover|password/reset|lost-password)(/|$|\?)", re.I),
    "logout": re.compile(r"/(logout|signout|sign-out)(/|$|\?)", re.I),
}


def map_auth(inventory):
    """Document the authentication surface. Returns findings (all info)."""
    out = []
    pages = inventory["pages"]
    # which auth workflows exist?
    found = {}
    for resp in pages:
        path = urlparse(resp.final_url).path
        for kind, rx in AUTH_PATHS.items():
            if rx.search(path):
                found.setdefault(kind, resp.final_url)
    # login forms (password field)
    login_forms = [f for f in inventory.get("forms", [])
                   if any(i.get("type") == "password" for i in f["inputs"])]
    # session cookies
    cookies = set()
    for resp in pages:
        c = resp.header("set-cookie")
        if c:
            cookies.add(c.split("=", 1)[0])
    mfa = any(MFA_HINTS.search(r.body or "") for r in pages)

    if found or login_forms or cookies:
        parts = []
        if found:
            parts.append("workflows: " + ", ".join(f"{k} ({v})" for k, v in found.items()))
        if login_forms:
            parts.append(f"{len(login_forms)} login form(s)")
        if cookies:
            parts.append("session cookie(s): " + ", ".join(sorted(cookies)))
        parts.append("MFA hints: " + ("yes" if mfa else "none seen"))
        out.append(finding("info", "info_leak", "Authentication surface mapped",
                          "Xlook mapped the login/auth area so you can test it: " + "; ".join(parts) + ". "
                          "Check password-reset for host-header poisoning and token leaks, and whether MFA is enforced.",
                          "Ensure strong auth, MFA where possible, and safe password-reset tokens.",
                          found.get("login", "(site)"), evidence="; ".join(parts)[:150], confidence="confirmed"))
    return out


def _similar(a, b):
    return SequenceMatcher(None, (a or "")[:4000], (b or "")[:4000]).ratio()


# ------------------------------------------------------------- role matrix (authorization depth)
# A privileged-looking area: reaching it as a lower role (while the public cannot) is escalation.
ADMIN_PATH = re.compile(r"/(admin|administrator|manage|management|internal|superuser|root|"
                        r"backend|staff|console|moderat)", re.I)
# A sensitive area that should need a login at all.
SENSITIVE_PATH = re.compile(r"/(admin|internal|manage|config|settings|dashboard|metrics|account|"
                            r"profile|billing|invoice|order|user|users|api/.*(user|account|admin|order))", re.I)
# Body that really means "you are not allowed", even with a 200 status.
DENY_BODY = re.compile(r"\b(log ?in|sign ?in|please authenticate|access denied|forbidden|"
                       r"not authori[sz]ed|unauthori[sz]ed|permission denied)\b", re.I)
# Default sensitive paths to probe even if the crawl never linked them.
SENSITIVE_DEFAULTS = ["/admin", "/admin/panel", "/admin/users", "/administrator", "/manage",
                      "/internal/metrics", "/dashboard", "/settings", "/config", "/api/admin"]
HIGH_ROLE = re.compile(r"admin|root|super|owner|staff", re.I)


def _classify(resp):
    """Did this role get IN or get BLOCKED? Conservative: anything unclear is 'denied'."""
    if resp is None or resp.status is None:
        return "error"
    if resp.status in (401, 403):
        return "denied"
    if resp.status in (301, 302, 303, 307, 308):
        return "denied"                       # redirect (usually to a login) = not allowed in
    if resp.status == 200:
        body = resp.body or ""
        if DENY_BODY.search(body[:1500]):
            return "denied"
        if len(body) < 30:
            return "empty"
        return "allowed"
    return "none"                             # 404 / 5xx: nothing there to protect


def _origins(inventory):
    out = set()
    for p in inventory["pages"]:
        u = urlparse(p.final_url)
        out.add(f"{u.scheme}://{u.netloc}")
    return out


def role_matrix(client, inventory, roles, candidates=None, max_points=200, log=None):
    """Test each endpoint as every role (low->high) to find broken access control.

    roles: list of (name, cookie). An 'anon' role (empty cookie) is added if absent.
    Flags two things, both detection-only:
      * missing authentication - the public (anon) reaches a sensitive endpoint;
      * vertical privilege escalation - a normal, logged-in role reaches an
        admin-only endpoint that the public cannot.
    """
    log = log or (lambda *a: None)
    roles = list(roles)
    if not any(c == "" for _, c in roles):
        roles = [("anon", "")] + roles
    out = []

    # build the candidate endpoint list (accept only plain URL strings)
    cand = set()
    for c in (candidates or []):
        if isinstance(c, str) and c.startswith(("http://", "https://")):
            cand.add(c)
        elif isinstance(c, (tuple, list)) and c and isinstance(c[0], str) and c[0].startswith("http"):
            cand.add(c[0])
    for p in inventory["pages"]:
        u = urlparse(p.final_url)
        cand.add(f"{u.scheme}://{u.netloc}{u.path}")
    for origin in _origins(inventory):
        for path in SENSITIVE_DEFAULTS:
            cand.add(origin + path)
    cand = sorted(cand)[:max_points]

    for url in cand:
        if not client.scope.allows(url)[0]:
            continue
        results = {}
        for name, cookie in roles:
            headers = {"Cookie": cookie} if cookie else {}
            try:
                r = client.get(url, headers=headers, allow_redirect=False)
            except Exception:  # noqa: BLE001
                r = None
            results[name] = (_classify(r), r)
        anon_state = results.get("anon", ("error", None))[0]
        path = urlparse(url).path

        # 1) missing authentication: the public reaches a PRIVILEGED endpoint.
        # Restricted to admin/internal-style paths so ordinary public pages
        # (/order, /account) and static dumps (/.git/config) are not mislabelled -
        # those are covered by other engines.
        if anon_state == "allowed" and ADMIN_PATH.search(path):
            out.append(finding("high", "misconfiguration",
                              f"Missing authentication on privileged endpoint {path}",
                              f"{url} returned real content to an anonymous request (no login). A sensitive endpoint should "
                              "require authentication. (Detection only - Xlook read the response, nothing more.)",
                              "Require a valid session for this endpoint and deny anonymous access.",
                              url, evidence="anonymous request was served (200, real body)", confidence="confirmed"))
            log(f"      missing auth: anonymous reached {path}")
            continue    # already the worst case for this URL

        # 2) vertical privilege escalation: a low role reaches an admin-only endpoint
        if ADMIN_PATH.search(path) and anon_state in ("denied", "none", "empty"):
            for name, cookie in roles:
                if not cookie or HIGH_ROLE.search(name):
                    continue                      # skip anon and the admin role itself
                if results[name][0] == "allowed":
                    out.append(finding("high", "misconfiguration",
                                      f"Privilege escalation: role '{name}' reached admin area {path}",
                                      f"{url} is blocked for the public but role '{name}' (a non-admin account) was let in. "
                                      "That is broken function-level authorization: a normal user can reach an admin-only "
                                      "endpoint. (Detection only.)",
                                      "Enforce the required role on the server for every admin endpoint, not just in the UI.",
                                      url, evidence=f"anon={anon_state}, {name}=allowed", confidence="confirmed"))
                    log(f"      privilege escalation: {name} reached {path}")
                    break
    return out


def idor_two_account(client, inventory, cookie_a, cookie_b, log=None):
    """Compare object-id endpoints across two accounts. Returns candidate findings."""
    log = log or (lambda *a: None)
    out, tested = [], set()
    from .normalize import template
    for url, names in inventory["params"].items():
        for name in names:
            if not ID_PARAMS.search(name):
                continue
            key = (template(url + "?x=1"), name)
            if key in tested:
                continue
            tested.add(key)
            probe = url + ("&" if "?" in url else "?") + f"{name}=1"
            ra = client.get(probe, headers={"Cookie": cookie_a})
            rb = client.get(probe, headers={"Cookie": cookie_b})
            if not ra or not rb or ra.status is None or rb.status is None:
                continue
            both_ok = ra.status == 200 and rb.status == 200
            same = _similar(ra.body, rb.body) > 0.95
            if both_ok and same and len(ra.body) > 50:
                out.append(finding("medium", "misconfiguration",
                                  f"Access-control candidate: '{name}' returns the same object to two accounts",
                                  f"At {url}, account A and account B both received the same object via '{name}'. If that "
                                  "object belongs to only one of them, this is an IDOR / broken access control. Confirm by "
                                  "checking whether B should be allowed to see A's object.",
                                  "Verify object ownership on the server for every request.",
                                  probe, evidence="two accounts, identical response", confidence="likely"))
                log(f"      IDOR candidate (2-account): {name} @ {url}")
            elif ra.status == 200 and rb.status in (401, 403) or (ra.status == 200 and rb.status in (301, 302)):
                pass   # access control appears to work - no finding
    return out

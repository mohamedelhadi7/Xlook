"""Login & authentication security checks (detection-only).

Login, registration and password-reset pages are where attackers push hardest,
and several real, paid weaknesses can be found WITHOUT attacking the login:

  * Account/username enumeration - the page reveals whether an email or username
    exists ("no account with that email" vs a generic reply). Lets an attacker
    build a list of valid users. [needs --active: one crafted request per form]
  * Credentials in the URL - a login form that submits with GET puts the password
    in the address bar, server logs and browser history. [passive]
  * Login over plain HTTP - credentials sent unencrypted. [passive]
  * Missing brute-force protection - raised as a manual check, never tested by
    hammering the login (that would be an attack). [info]

What it deliberately does NOT do, to stay detection-only and within bug-bounty
rules: brute-force or default-credential guessing, and anything that needs a
real login. It fills forms with an obviously fake, non-existent identity only.
"""
import re
from urllib.parse import urlparse, urlencode

from ..findings import finding

# common auth paths to look at even if the crawl did not link them
AUTH_PATHS = ["/login", "/signin", "/sign-in", "/account/login", "/users/login",
              "/forgot", "/forgot-password", "/password/reset", "/reset-password", "/recover"]

# a reply that leaks whether an account exists (generic "invalid username OR password" must NOT match)
ENUM_RE = re.compile(r"(no (account|user)\b|not registered|does(n't| not) exist|"
                     r"unknown (user|email|account)|(user|email|account)[^.]{0,20}not found|"
                     r"no such (user|account|email))", re.I)

FAKE_EMAIL = "xlook.nouser.9z1q@example-invalid.test"
FAKE_USER = "xlook_nouser_9z1q"
FAKE_PASS = "xlNope!0000zzz"


def _is_local(host):
    return host in ("127.0.0.1", "localhost", "::1") or host.startswith(("127.", "10.", "192.168.", "172."))


def _classify_form(form):
    """Is this a login / reset / register form? Return the kind or None."""
    types = {i.get("type", "").lower() for i in form.get("inputs", [])}
    names = " ".join(i.get("name", "").lower() for i in form.get("inputs", []))
    action = form.get("action", "").lower()
    has_pw = "password" in types or "password" in names
    has_email = "email" in types or "email" in names
    if re.search(r"forgot|reset|recover", action) or (has_email and not has_pw and re.search(r"forgot|reset|recover", names)):
        return "reset"
    if has_pw and re.search(r"register|signup|sign-up|join", action + names):
        return "register"
    if has_pw:
        return "login"
    if has_email and re.search(r"forgot|reset|recover", action + names):
        return "reset"
    return None


def _auth_forms(inventory):
    out = []
    seen = set()
    for f in inventory.get("forms", []):
        kind = _classify_form(f)
        if kind and f.get("action") not in seen:
            seen.add(f.get("action"))
            out.append((kind, f))
    return out


def check(client, inventory, active=False, log=None):
    log = log or (lambda *a: None)
    out = []
    forms = _auth_forms(inventory)
    if not forms:
        return out

    login_seen = False
    for kind, form in forms:
        action = form.get("action", "")
        host = urlparse(action).netloc.split(":")[0]
        path = urlparse(action).path or "/"

        # passive: login form submitted with GET -> credentials end up in the URL
        if kind in ("login", "register") and form.get("method") == "get":
            out.append(finding("medium", "misconfiguration",
                              f"Login form submits with GET ({path})",
                              "The form uses method=GET, so the username and password are placed in the URL - visible in "
                              "browser history, server logs and the Referer header. (Detection only.)",
                              "Use method=POST for any form that carries credentials.",
                              action, evidence="form method=GET with a password field", confidence="confirmed"))

        # passive: login served over plain HTTP (never flagged for local test hosts)
        if kind in ("login", "register") and action.startswith("http://") and not _is_local(host):
            out.append(finding("high", "misconfiguration",
                              f"Login sent over plain HTTP ({path})",
                              "Credentials are submitted without TLS, so anyone on the network path can read them.",
                              "Serve the login page and its form target over HTTPS only.",
                              action, evidence="http:// form action on a login form", confidence="confirmed"))

        if kind == "login":
            login_seen = True

        # active: account enumeration (one crafted request with a fake identity)
        if active:
            f = _enum_probe(client, kind, form, log)
            if f:
                out.append(f)

    # honest manual-check lead (info, so it never counts as a false positive on a clean site)
    if login_seen:
        out.append(finding("info", "misconfiguration", "Check login for rate-limiting / lockout (manual)",
                          "Xlook does not brute-force logins, so it cannot measure this. Verify by hand that repeated "
                          "failed logins are rate-limited or locked out - missing protection enables credential stuffing.",
                          "Add rate-limiting, account lockout or a CAPTCHA after several failed attempts.",
                          forms[0][1].get("action", ""), evidence="login form present; brute-force protection not auto-tested",
                          confidence="possible"))
    return out


def _enum_probe(client, kind, form, log):
    """Submit ONE request with a clearly fake, non-existent identity and see if the
    response reveals that the account does not exist."""
    data = {}
    for i in form.get("inputs", []):
        name, typ = i.get("name", ""), i.get("type", "").lower()
        if not name:
            continue
        if typ == "email" or "email" in name.lower():
            data[name] = FAKE_EMAIL
        elif typ == "password":
            data[name] = FAKE_PASS
        elif re.search(r"user|login|name", name.lower()):
            data[name] = FAKE_USER
        else:
            data[name] = "x"
    action = form.get("action", "")
    if not action or not client.scope.allows(action)[0]:
        return None
    try:
        if form.get("method") == "get":
            r = client.get(action + ("&" if "?" in action else "?") + urlencode(data))
        else:
            r = client.get(action, method="POST", body=urlencode(data),
                           headers={"Content-Type": "application/x-www-form-urlencoded"})
    except Exception:  # noqa: BLE001
        return None
    body = (r.body or "")[:4000]
    if ENUM_RE.search(body):
        where = "password reset" if kind == "reset" else "login"
        log(f"      account enumeration via {where}: {urlparse(action).path}")
        return finding("medium", "info_leak",
                     f"Account enumeration via {where} ({urlparse(action).path})",
                     f"Submitting a non-existent identity made the {where} page reveal that the account does not exist, "
                     "instead of giving a generic reply. An attacker can use this to confirm which emails or usernames "
                     "are registered. (Detection only - Xlook sent one request with a fake, non-existent identity.)",
                     "Return an identical, generic message whether or not the account exists (e.g. 'If that account "
                     "exists, we've sent a reset link').",
                     action, evidence="response distinguishes a non-existent account", confidence="confirmed")
    return None

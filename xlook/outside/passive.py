"""Passive checks: things Xlook learns just by reading the pages it already
fetched, without sending anything unusual. These are always safe to run.

  * security headers that are missing (clickjacking, MIME sniffing, HTTPS...)
  * cookies without HttpOnly / Secure / SameSite
  * the server telling everyone its exact software version
  * a permissive CORS policy
  * TLS certificate problems (recorded by the HTTP client)
  * secrets printed in HTML pages or JavaScript files (secret-sentry engine)
"""
import re
from urllib.parse import urlparse

from ..findings import finding
from ..inside import secret_rules
from . import secrets_web

SECRET_NAMES = {"private_key_block": ("Private key", "critical"), "aws_access_key_id": ("AWS access key", "high"),
                "aws_secret_access_key": ("AWS secret key", "critical"), "github_token": ("GitHub token", "high"),
                "github_fine_grained_pat": ("GitHub token", "high"), "slack_token": ("Slack token", "high"),
                "slack_webhook": ("Slack webhook", "medium"), "google_api_key": ("Google API key", "high"),
                "stripe_live_key": ("Stripe LIVE key", "critical"), "stripe_test_key": ("Stripe test key", "low"),
                "twilio_api_key": ("Twilio key", "high"), "jwt": ("JSON Web Token", "medium")}

SECURITY_HEADERS = {
    "content-security-policy": ("medium", "Content-Security-Policy",
        "Without a Content Security Policy, an injected script runs with no restriction, so an XSS bug becomes far worse.",
        "Add a Content-Security-Policy header that limits where scripts may load from."),
    "x-frame-options": ("low", "X-Frame-Options (or CSP frame-ancestors)",
        "The page can be loaded invisibly inside another site and the user tricked into clicking (clickjacking).",
        "Send X-Frame-Options: DENY, or a CSP frame-ancestors directive."),
    "x-content-type-options": ("low", "X-Content-Type-Options",
        "Browsers may guess the type of a response and run it as script (MIME sniffing).",
        "Send X-Content-Type-Options: nosniff."),
    "strict-transport-security": ("low", "Strict-Transport-Security (HSTS)",
        "Without HSTS, a visitor's first request can be downgraded to plain HTTP and intercepted.",
        "Send Strict-Transport-Security: max-age=63072000 (on HTTPS sites)."),
}


def redact(v):
    return v[:4] + "..." + v[-3:] if len(v) > 10 else v[:2] + "***"


def check_response(resp, is_js=False):
    """Checks that apply to one fetched page or script."""
    out = []
    url = resp.final_url
    body = resp.body
    # ---- secrets in the body (pages and JS) ----
    seen = set()
    where = "JavaScript file" if is_js else "page"
    for name, _c, value in secret_rules.find_regex_secrets(body):
        if value in seen:
            continue
        seen.add(value)
        label, sev = SECRET_NAMES.get(name, ("Secret / API key", "medium"))
        out.append(finding(sev, "secret", f"{label} exposed in a {where}",
                           f"This credential is sent to every visitor's browser inside {url}. Anyone can read it with "
                           "'View source' and use it.",
                           "Remove the secret from front-end code; keep keys on the server and proxy requests through it; rotate the key.",
                           url, evidence=redact(value), confidence="confirmed"))
    for name, label, sev, value in secrets_web.find(body):      # the extended provider set
        if value in seen:
            continue
        seen.add(value)
        out.append(finding(sev, "secret", f"{label} exposed in a {where}",
                           f"This credential is served to every visitor inside {url}.",
                           "Remove it from front-end code and rotate it.", url, evidence=redact(value), confidence="confirmed"))
    # ---- JavaScript source map exposed (reveals full source + often secrets) ----
    if is_js:
        m = re.search(r"//#\s*sourceMappingURL=(\S+\.map)", body)
        if m and not m.group(1).startswith("data:"):
            out.append(finding("low", "info_leak", "JavaScript source map is referenced",
                              f"{url} points to a source map ({m.group(1)}). If it is reachable, it rebuilds the original "
                              "source code (with comments and sometimes secrets).",
                              "Do not deploy .map files to production.", url, evidence=m.group(1)[:60], confidence="confirmed"))
        return out
    # ---- security headers ----
    for h, (sev, label, why, fix) in SECURITY_HEADERS.items():
        if h not in resp.headers:
            out.append(finding(sev, "missing_header", f"Missing security header: {label}", why, fix, url, confidence="confirmed"))
    # ---- cookies ----
    cookie = resp.header("set-cookie")
    if cookie:
        name = cookie.split("=", 1)[0]
        low = cookie.lower()
        flags = [f for f in ("httponly", "secure", "samesite") if f not in low]
        if flags:
            out.append(finding("medium" if "httponly" in flags else "low", "cookie",
                              f"Cookie '{name}' is missing {', '.join(f.title() for f in flags)}",
                              "Without HttpOnly a stolen-script can read the session cookie; without Secure it can travel over "
                              "plain HTTP; without SameSite it is sent on cross-site requests (CSRF).",
                              "Set the HttpOnly, Secure and SameSite attributes on session cookies.", url,
                              evidence=cookie[:80], confidence="confirmed"))
    # ---- CORS ----
    if resp.header("access-control-allow-origin") == "*":
        sev = "medium" if resp.header("access-control-allow-credentials").lower() == "true" else "low"
        out.append(finding(sev, "cors", "CORS allows any website (Access-Control-Allow-Origin: *)",
                          "Any other website can read this response from a logged-in visitor's browser."
                          + (" With credentials allowed, that includes their private data." if sev == "medium" else ""),
                          "Return only the specific origins you trust, never '*' together with credentials.", url,
                          confidence="confirmed"))
    # ---- version disclosure ----
    server = resp.header("server")
    powered = resp.header("x-powered-by")
    for value, src in ((server, "Server"), (powered, "X-Powered-By")):
        if value and re.search(r"\d+\.\d+", value):
            out.append(finding("info", "version_disclosure", f"Software version disclosed in the {src} header",
                              f"The site announces '{value}'. Attackers use the exact version to look up known exploits. "
                              "(Programs usually do not pay for this alone, but fix it.)",
                              "Hide version numbers (e.g. ServerTokens Prod in Apache; remove X-Powered-By).", url,
                              evidence=f"{src}: {value}", confidence="confirmed"))
    # ---- directory listing ----
    if re.search(r"<title>\s*Index of /|<h1>\s*Index of /", body):
        out.append(finding("medium", "directory_listing", "Directory listing is enabled",
                          f"{url} shows the list of files in the folder, exposing files that were not meant to be found.",
                          "Turn off automatic directory listing (Options -Indexes in Apache; autoindex off in nginx).", url,
                          confidence="confirmed"))
    return out


def check_tls(client):
    out = []
    for host, msg in client.tls_issues.items():
        out.append(finding("medium", "tls", f"TLS certificate problem on {host}",
                          f"When Xlook connected, {msg}. Visitors get security warnings and traffic can be intercepted.",
                          "Install a valid certificate (e.g. free from Let's Encrypt) that matches the host name.",
                          f"https://{host}/", confidence="confirmed"))
    return out

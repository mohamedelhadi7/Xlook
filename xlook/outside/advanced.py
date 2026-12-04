"""Higher-value modern checks that are safe to run (mostly passive).

  CORS reflected origin : many sites echo ANY Origin header back in
                          Access-Control-Allow-Origin. With credentials allowed,
                          any website can read a logged-in user's data. Far more
                          serious than a static '*', and a common paid bug.
  GraphQL introspection : if a /graphql endpoint answers an introspection query,
                          the whole API schema (every hidden query and field) is
                          public - a strong lead for further manual testing.
  subdomain takeover    : a sub-domain whose DNS points at a cloud service that
                          is no longer claimed (GitHub Pages, S3, Heroku...) can
                          be taken over by anyone. Detected by the tell-tale
                          "unclaimed" page each service returns. High value, and
                          it pairs with the sub-domain recon.
"""
import json
from urllib.parse import urlparse

from ..findings import finding

# service -> (regex signature in the page that means "unclaimed")
TAKEOVER_FINGERPRINTS = {
    "GitHub Pages": r"There isn't a GitHub Pages site here|For root URLs \(like http://example\.com/\) you must provide",
    "Amazon S3": r"NoSuchBucket|The specified bucket does not exist",
    "Heroku": r"No such app|herokucdn\.com/error-pages/no-such-app\.html",
    "Shopify": r"Sorry, this shop is currently unavailable",
    "Fastly": r"Fastly error: unknown domain",
    "Pantheon": r"The gods are wise, but do not know of the site which you seek",
    "Tumblr": r"Whatever you were looking for doesn't currently exist at this address",
    "Bitbucket": r"Repository not found",
    "Ghost": r"The thing you were looking for is no longer here, or never was",
    "Surge.sh": r"project not found",
    "Zendesk": r"Help Center Closed",
    "Readthedocs": r"unknown to Read the Docs|The requested page does not exist",
    "Netlify": r"Not Found - Request ID",
    "Unbounce": r"The requested URL was not found on this server",
    "Cargo": r"If you're moving your domain away from Cargo",
}

INTROSPECTION = '{"query":"{__schema{queryType{name} types{name}}}"}'
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/v1/graphql", "/query", "/graphql/console"]


def check_cors(client, pages):
    """Send a chosen Origin and see if the server reflects it back."""
    out, seen = [], set()
    evil = "https://xlook-evil.example.net"
    for resp in pages:
        origin = f"{urlparse(resp.final_url).scheme}://{urlparse(resp.final_url).netloc}"
        if origin in seen:
            continue
        seen.add(origin)
        r = client.get(resp.final_url, headers={"Origin": evil})
        if r is None:
            continue
        acao = r.header("access-control-allow-origin")
        creds = r.header("access-control-allow-credentials").lower() == "true"
        if acao == evil:
            out.append(finding("high" if creds else "medium", "cors",
                              "CORS reflects any Origin" + (" WITH credentials" if creds else ""),
                              f"The server echoed our attacker Origin ({evil}) back in Access-Control-Allow-Origin. "
                              + ("Because credentials are allowed, any website can read this user's private data." if creds
                                 else "Any website can read responses from this endpoint."),
                              "Reflect only Origins from an allow-list; never reflect an arbitrary Origin with credentials.",
                              origin + "/", evidence=f"ACAO: {acao}; credentials: {creds}", confidence="confirmed"))
            continue
        # 'null' origin: a sandboxed iframe sends Origin: null; some servers whitelist it
        rn = client.get(resp.final_url, headers={"Origin": "null"})
        if rn is not None and rn.header("access-control-allow-origin") == "null":
            nc = rn.header("access-control-allow-credentials").lower() == "true"
            out.append(finding("high" if nc else "medium", "cors",
                              "CORS allows the 'null' origin" + (" WITH credentials" if nc else ""),
                              "The server trusts Origin: null, which any attacker page can produce from a sandboxed iframe, "
                              + ("and credentials are allowed, so it can read this user's private data." if nc
                                 else "so it can read responses from this endpoint."),
                              "Never allow the 'null' origin; reflect only Origins from an allow-list.",
                              origin + "/", evidence=f"ACAO: null; credentials: {nc}", confidence="confirmed"))
    return out


def check_graphql(client, origins):
    out = []
    for origin in origins:
        for path in GRAPHQL_PATHS:
            url = origin.rstrip("/") + path
            if not client.scope.allows(url)[0]:
                continue
            r = client.get(url, method="POST", body=INTROSPECTION, headers={"Content-Type": "application/json"})
            if r is None or r.status is None:
                continue
            if r.status == 200 and '"__schema"' in r.body and '"queryType"' in r.body:
                out.append(finding("medium", "info_leak", "GraphQL introspection is enabled",
                                  f"{url} answered an introspection query, exposing the full API schema (every query, "
                                  "mutation and field, including hidden ones). This is a map for further attacks.",
                                  "Disable introspection in production.", url, evidence="__schema returned", confidence="confirmed"))
                break
    return out


def check_takeover(client, hosts, log=None):
    """hosts: list of host names (from recon). Fetch each and match an 'unclaimed' fingerprint."""
    import re
    log = log or (lambda *a: None)
    out = []
    for host in hosts:
        url = f"https://{host}/"
        if not client.scope.allows(url)[0]:
            continue
        r = client.get(url, allow_redirect=False)
        if r is None or not r.body:
            r = client.get(f"http://{host}/", allow_redirect=False)
        if r is None or not r.body:
            continue
        for service, sig in TAKEOVER_FINGERPRINTS.items():
            if re.search(sig, r.body, re.I):
                out.append(finding("high", "exposed_panel", f"Possible subdomain takeover: {host} ({service})",
                                  f"{host} points at {service}, but {service} returns its 'unclaimed' page. If the resource "
                                  "was deleted, an attacker can register it and serve content from your sub-domain "
                                  "(phishing, cookie theft).",
                                  f"Remove the dangling DNS record for {host}, or re-claim the {service} resource.",
                                  url, evidence=f"{service} unclaimed-page signature", confidence="likely"))
                log(f"      takeover candidate: {host} ({service})")
                break
    return out

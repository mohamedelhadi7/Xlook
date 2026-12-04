"""Subdomain recon - Xlook's version of subfinder.

Before testing a company you want to know all its sub-domains (api.x.com,
admin.x.com, dev.x.com...), because each is a separate attack surface and old
forgotten ones are where bugs hide.

Primary source: Certificate Transparency logs. Every HTTPS certificate issued
is published in public CT logs, and each certificate lists the host names it
covers. Querying crt.sh for a domain returns the sub-domains that have ever had
a certificate - completely passively, without sending anything to the target.

Then (optionally) Xlook resolves each name in DNS to see which are live, and
keeps only the ones your scope allows. It never scans a sub-domain that is not
in scope.

Network note: crt.sh is queried from the machine running Xlook. The fetch is
wrapped so tests can supply canned data, and a failure is reported, not fatal.
"""
import json
import socket
import ssl
import urllib.error
import urllib.request

CRTSH = "https://crt.sh/?q=%25.{domain}&output=json"
UA = "Xlook/0.2 (+subdomain recon; authorised testing only)"


def _fetch_crtsh(domain, timeout=30):
    req = urllib.request.Request(CRTSH.format(domain=domain), headers={"User-Agent": UA})
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return json.load(r)


def from_crtsh(domain, fetch=None, log=None):
    """Return the sorted set of sub-domains of `domain` seen in CT logs."""
    log = log or (lambda *a: None)
    fetch = fetch or _fetch_crtsh
    try:
        data = fetch(domain)
    except (urllib.error.URLError, OSError, ValueError, TimeoutError) as e:
        log(f"      crt.sh lookup failed for {domain}: {e}")
        return []
    names = set()
    for row in data:
        for field in ("common_name", "name_value"):
            val = row.get(field) or ""
            for name in val.split("\n"):
                name = name.strip().lstrip("*.").lower()
                if name.endswith("." + domain) or name == domain:
                    if "@" not in name and not name.startswith("*"):
                        names.add(name)
    return sorted(names)


def resolves(host):
    try:
        socket.getaddrinfo(host, None)
        return True
    except (socket.gaierror, OSError):
        return False


def discover_subdomains(domain, scope, fetch=None, check_dns=False, log=None):
    """Find sub-domains, keep the in-scope ones, optionally keep only live ones.
    Returns [(host, resolves_or_None)]."""
    log = log or (lambda *a: None)
    subs = from_crtsh(domain, fetch=fetch, log=log)
    out = []
    for host in subs:
        if not scope.allows("https://" + host + "/")[0]:
            continue
        live = resolves(host) if check_dns else None
        if check_dns and not live:
            continue
        out.append((host, live))
    log(f"      {len(out)} in-scope sub-domain(s) of {domain}")
    return out


def seeds_from_domain(domain, scope, fetch=None, check_dns=False, log=None):
    """Turn discovered sub-domains into seed URLs for the crawler."""
    return [f"https://{host}/" for host, _ in discover_subdomains(domain, scope, fetch, check_dns, log)]

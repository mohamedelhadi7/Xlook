"""Extra URL sources that widen a scan beyond what the crawler finds by links.

  robots.txt  : lists paths the site asked crawlers to avoid - which is exactly
                where interesting admin/old areas often are. Xlook reads it to
                DISCOVER those paths (it does not treat them as off-limits for an
                authorised test), and follows any Sitemap: lines.
  sitemap.xml : the site's own list of its URLs.
  web archive : the Wayback Machine (web.archive.org) remembers URLs that used to
                exist - old endpoints and parameters that are still live but no
                longer linked. Queried passively; the target is never touched.

All discovered URLs are filtered through the Scope guard before use.
"""
import re
from urllib.parse import urljoin, urlparse

SITEMAP_LOC = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.I)
WAYBACK = "https://web.archive.org/cdx/search/cdx?url={domain}/*&output=text&fl=original&collapse=urlkey&limit=2000"


def from_robots(client, origin, log=None):
    """Return (paths, sitemaps) found in robots.txt."""
    log = log or (lambda *a: None)
    r = client.get(urljoin(origin, "/robots.txt"))
    paths, sitemaps = set(), set()
    if not r or r.status != 200 or "html" in r.header("content-type"):
        return [], []
    for line in r.body.splitlines():
        line = line.strip()
        m = re.match(r"(?i)(?:dis)?allow\s*:\s*(\S+)", line)
        if m and m.group(1) not in ("/", "*"):
            path = m.group(1).split("*")[0].split("$")[0]
            if path.startswith("/"):
                paths.add(urljoin(origin, path))
        m = re.match(r"(?i)sitemap\s*:\s*(\S+)", line)
        if m:
            sitemaps.add(m.group(1))
    log(f"      robots.txt: {len(paths)} path(s), {len(sitemaps)} sitemap(s)")
    return sorted(paths), sorted(sitemaps)


def from_sitemap(client, url, depth=0, log=None):
    """Return URLs from a sitemap (follows nested sitemap indexes, shallowly)."""
    log = log or (lambda *a: None)
    if depth > 2:
        return []
    r = client.get(url)
    if not r or r.status != 200:
        return []
    locs = SITEMAP_LOC.findall(r.body)
    urls, nested = [], []
    for loc in locs:
        (nested if loc.endswith(".xml") else urls).append(loc)
    for sm in nested[:20]:
        if client.scope.allows(sm)[0]:
            urls += from_sitemap(client, sm, depth + 1, log)
    log(f"      sitemap {url}: {len(urls)} url(s)")
    return urls


def from_wayback(domain, scope, fetch=None, log=None):
    """Historical URLs for a domain from the Wayback Machine (passive)."""
    log = log or (lambda *a: None)
    import urllib.request
    fetch = fetch or (lambda url: urllib.request.urlopen(
        urllib.request.Request(url, headers={"User-Agent": "Xlook/0.3 recon"}), timeout=30).read().decode("utf-8", "ignore"))
    try:
        text = fetch(WAYBACK.format(domain=domain))
    except (OSError, ValueError) as e:
        log(f"      wayback lookup failed for {domain}: {e}")
        return []
    out, seen = [], set()
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("http"):
            continue
        key = line.split("?")[0]
        if key in seen:
            continue
        seen.add(key)
        if scope.allows(line)[0]:
            out.append(line)
    log(f"      wayback: {len(out)} in-scope historical URL(s) for {domain}")
    return out


def gather(client, origins, scope, use_wayback=False, log=None):
    """Collect seeds from robots.txt, sitemaps and (optionally) the web archive."""
    seeds = set()
    for origin in origins:
        paths, sitemaps = from_robots(client, origin, log)
        seeds.update(p for p in paths if scope.allows(p)[0])
        for sm in sitemaps + [urljoin(origin, "/sitemap.xml")]:
            if scope.allows(sm)[0]:
                seeds.update(u for u in from_sitemap(client, sm, log=log) if scope.allows(u)[0])
    if use_wayback:
        for host in scope.hosts():
            seeds.update(from_wayback(host, scope, log=log))
    return sorted(seeds)

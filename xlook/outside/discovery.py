"""Content discovery - Xlook's version of ffuf / dirsearch.

A crawler only finds pages that are linked. Content discovery finds the ones
that are NOT linked: /admin, /backup, /api, /.git/, old files... by asking the
server for each name in a wordlist and keeping the ones that exist.

It is just a list of normal GET requests (scope-checked, rate-paced, run
concurrently). To avoid false alarms from a server that answers "200 OK" to
everything, it first requests two random names that cannot exist and learns
what "not found" looks like (status AND body length); real hits must differ.
"""
import os
import uuid
from urllib.parse import urljoin, urlparse

from ..findings import finding

BUILTIN_WORDLIST = os.path.join(os.path.dirname(__file__), "wordlists", "common.txt")

# Paths that are interesting enough to report as a finding when found (not just listed)
INTERESTING = {
    "exposed_file": ["backup", ".sql", ".zip", ".tar", ".gz", ".bak", ".old", ".env", ".git", ".svn", ".hg", "dump",
                     "id_rsa", ".pem", ".key", "credentials", "secret", ".htpasswd", ".npmrc", ".bash_history",
                     "docker-compose", "wp-config", "database.yml", ".aws"],
    # a plain /login or /dashboard is normal; these are the genuinely risky management panels
    "exposed_panel": ["phpmyadmin", "pma", "adminer", "manager/html", "webmin", "cpanel", "wp-admin", "actuator/env"],
    "info_leak": ["phpinfo", "info.php", "server-status", "server-info", ".DS_Store", ".htaccess", "actuator",
                  "metrics", "swagger", "api-docs", "openapi", "error_log", "access_log"],
}


def classify(path):
    low = path.lower()
    for cat, needles in INTERESTING.items():
        if any(n in low for n in needles):
            return cat
    return None


def load_wordlist(path=None):
    words = []
    src = path or BUILTIN_WORDLIST
    try:
        with open(src, encoding="utf-8", errors="ignore") as f:
            for line in f:
                w = line.strip()
                if w and not w.startswith("#"):
                    words.append(w.lstrip("/"))
    except OSError:
        return []
    seen, out = set(), []
    for w in words:
        if w not in seen:
            seen.add(w)
            out.append(w)
    return out


def _baseline(client, origin):
    """Learn what a 'not found' looks like on this host."""
    samples = []
    for _ in range(2):
        r = client.get(urljoin(origin, f"xlook{uuid.uuid4().hex}"))
        samples.append((r.status, len(r.body)))
    statuses = {s for s, _ in samples}
    lengths = {ln for _, ln in samples}
    # if random paths return 200, length-based detection is unreliable -> flag
    broken = 200 in statuses
    return {"statuses": statuses, "lengths": lengths, "broken": broken}


def run(client, inventory, wordlist=None, log=None, report_all=False):
    log = log or (lambda *a: None)
    words = load_wordlist(wordlist)
    if not words:
        log("      content discovery: no wordlist loaded")
        return [], []
    origins = sorted({f"{urlparse(r.final_url).scheme}://{urlparse(r.final_url).netloc}/" for r in inventory["pages"]})
    out, discovered = [], []
    for origin in origins:
        base = _baseline(client, origin)
        if base["broken"]:
            out.append(finding("info", "info_leak", "Server answers 200 OK to missing pages",
                              f"{origin} returns 200 for random paths, so content discovery is unreliable here and was skipped.",
                              "Return a proper 404 for missing pages.", origin, confidence="confirmed"))
            continue
        urls = [urljoin(origin, w) for w in words]
        hits = client.get_many(urls, allow_redirect=False)
        for r in hits:
            if r.status is None:
                continue
            found = (r.status not in base["statuses"] and r.status < 500) or \
                    (r.status == 200 and len(r.body) not in base["lengths"])
            if r.status in (301, 302, 307, 308) or (200 <= r.status < 300) or r.status in (401, 403):
                found = r.status not in base["statuses"] or (r.status == 200 and len(r.body) not in base["lengths"])
            if not found:
                continue
            discovered.append((r.url, r.status))
            log(f"      discovered {r.url} ({r.status})")
            cat = classify(urlparse(r.url).path)
            if cat and r.status in (200, 301, 302, 401, 403):
                locked = r.status in (401, 403)
                sev = {"exposed_file": "high", "exposed_panel": "medium", "info_leak": "low"}[cat]
                out.append(finding("low" if locked else sev, cat,
                                  f"{'Protected' if locked else 'Reachable'}: {urlparse(r.url).path}",
                                  "Content discovery found this path that is not linked from the site. "
                                  + ("It needs authentication (good), but its existence is confirmed." if locked
                                     else "Confirm what it exposes."),
                                  "Remove it if it should not be public, or restrict it by IP / login.",
                                  r.url, evidence=f"HTTP {r.status}", confidence="confirmed"))
    return out, discovered

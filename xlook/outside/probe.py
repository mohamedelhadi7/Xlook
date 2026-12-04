"""Probe for files and panels that should not be reachable from the internet.

Xlook asks the server for a short, fixed list of well-known risky paths (a
forgotten '.env', an exposed '.git' folder, a database admin panel...). Each
is a single, harmless GET request, exactly what a browser would send. It reads
the answer; it never logs in, uploads, or changes anything.

To avoid false alarms from sites that answer "200 OK" to everything, Xlook
first asks for a random path that cannot exist. If the site says 200 to that,
its "not found" handling is broken and path probing is skipped (reported once).
"""
import re
import uuid
from urllib.parse import urljoin

from ..findings import finding
from ..inside import secret_rules

# (path, category, severity, title, why, fix, body-signature-or-None)
PATHS = [
    (".env", "exposed_file", "high", "Environment file (.env) is reachable",
     "'.env' files hold database passwords and API keys. If the web server returns it, anyone can read every secret.",
     "Block dotfiles in the web server and keep .env outside the web root; rotate the exposed secrets.",
     re.compile(r"(?mi)^[A-Z0-9_]+\s*=")),
    (".git/config", "exposed_file", "high", "Git repository (.git) is exposed",
     "An exposed .git folder lets anyone download the whole source code and its history, including secrets once committed.",
     "Deny access to /.git/ in the web server, or deploy without the .git folder.",
     re.compile(r"\[core\]|repositoryformatversion")),
    (".git/HEAD", "exposed_file", "high", "Git repository (.git) is exposed",
     "An exposed .git folder lets anyone reconstruct the source code.",
     "Deny access to /.git/ in the web server.", re.compile(r"ref:\s*refs/")),
    ("backup.zip", "exposed_file", "high", "Backup archive is downloadable (backup.zip)",
     "Backup archives often contain the whole site and its database. Attackers try common names like this.",
     "Remove backups from the web root.", None),
    ("backup.sql", "exposed_file", "high", "Database dump is downloadable (backup.sql)",
     "A SQL dump exposes the entire database, including user accounts and password hashes.",
     "Remove the dump from the web root.", re.compile(r"(?i)INSERT INTO|CREATE TABLE")),
    ("config.php.bak", "exposed_file", "high", "Backup of a config file is readable (config.php.bak)",
     "Web servers serve '.bak' files as plain text, exposing the database password inside config.php.",
     "Delete backup copies of configuration files.", None),
    (".DS_Store", "info_leak", "low", "macOS .DS_Store file is exposed",
     "A .DS_Store file leaks the names of other files in the folder, helping an attacker find more.",
     "Block .DS_Store in the web server and remove it.", None),
    ("phpinfo.php", "info_leak", "medium", "phpinfo() page is reachable",
     "phpinfo() reveals the server's paths, modules, versions and environment variables (sometimes secrets).",
     "Delete the phpinfo page.", re.compile(r"(?i)phpinfo\(\)|PHP Version")),
    ("server-status", "info_leak", "medium", "Apache server-status page is reachable",
     "This page lists the requests other visitors are making, leaking URLs and sometimes tokens.",
     "Restrict mod_status to localhost.", re.compile(r"Apache Server Status")),
    ("admin", "exposed_panel", "medium", "Administration panel is reachable",
     "An admin login page open to the whole internet is a target for password guessing and known-panel exploits.",
     "Restrict the admin area by IP / VPN and require strong authentication + MFA.",
     re.compile(r"(?i)<title[^>]*>[^<]*admin|administrator|dashboard|sign in")),
    ("phpmyadmin/", "exposed_panel", "high", "phpMyAdmin database panel is reachable",
     "phpMyAdmin gives direct access to the database. Exposed instances are hit by password guessing and known exploits.",
     "Never expose phpMyAdmin to the internet; restrict by IP / VPN.", re.compile(r"(?i)phpMyAdmin")),
    ("adminer.php", "exposed_panel", "high", "Adminer database panel is reachable",
     "Adminer is a single-file database admin tool; exposed copies let attackers reach the database.",
     "Remove Adminer or restrict it by IP.", re.compile(r"(?i)Adminer|Login - Adminer")),
    (".env.bak", "exposed_file", "high", "Backup environment file (.env.bak) is reachable",
     "A backup of the secrets file, readable as plain text.", "Remove it and rotate the secrets.",
     re.compile(r"(?mi)^[A-Z0-9_]+\s*=")),
    ("wp-config.php.bak", "exposed_file", "high", "WordPress config backup is readable",
     "wp-config.php.bak is served as plain text and contains the database password.", "Delete the backup.",
     re.compile(r"(?i)DB_PASSWORD|DB_NAME")),
]


def _base_origins(inventory):
    origins = set()
    for resp in inventory["pages"]:
        from urllib.parse import urlparse
        p = urlparse(resp.final_url)
        origins.add(f"{p.scheme}://{p.netloc}/")
    return sorted(origins)


def run(client, inventory, log=None):
    log = log or (lambda *a: None)
    out = []
    for origin in _base_origins(inventory):
        # calibrate: does this server 404 properly?
        marker = client.get(urljoin(origin, f"xlook-{uuid.uuid4().hex}.nope"))
        baseline_200 = marker.status == 200
        if baseline_200:
            out.append(finding("info", "info_leak", "Server answers 200 OK to missing pages",
                              f"{origin} returns '200 OK' even for a page that does not exist, so Xlook cannot reliably "
                              "tell real files from fake ones. File probing was skipped for this host.",
                              "Return a proper 404 for missing pages.", origin, confidence="confirmed"))
            continue
        by_url = {urljoin(origin, path): (path, cat, sev, title, why, fix, sig) for path, cat, sev, title, why, fix, sig in PATHS}
        for resp in client.get_many(list(by_url)):
            path, cat, sev, title, why, fix, sig = by_url[resp.url]
            if resp.status != 200 or not resp.body:
                continue
            if sig and not sig.search(resp.body[:4000]):
                continue      # looks like a generic page, not the real thing
            url = resp.url
            # mask obvious password=... / key=... so a shared report draft does not leak them
            ev = re.sub(r"(?i)(pass(?:word)?|secret|key|token)\s*[=:]\s*\S+", r"\1=***", resp.body[:80]).replace("\n", " ")
            f = finding(sev, cat, title, why, fix, url, evidence=ev[:60], confidence="confirmed")
            out.append(f)
            log(f"      found {url} ({resp.status})")
            # if a secrets file is exposed, surface the actual secrets inside it
            if cat == "exposed_file":
                for name, _c, value in secret_rules.find_regex_secrets(resp.body[:8000]):
                    label = name.replace("_", " ")
                    out.append(finding("critical", "secret", f"Secret exposed via {path}: {label}",
                                      f"The exposed file {url} contains a live-looking secret.",
                                      "Rotate this secret immediately and block the file.", url,
                                      evidence=(value[:4] + "..."), confidence="confirmed"))
    return out

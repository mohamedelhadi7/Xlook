"""Inside mode: read a website's source code (and optionally its git history)
and report the mistakes an attacker would look for.

Engines used:
  code_python   - sqli-guard's AST checker (Python: SQLi, command injection, path
                  traversal, weak password hashing, insecure deserialization)
  code_patterns - line rules for PHP, JavaScript/TypeScript, Java (and Flask SSTI)
  secret_rules  - secret-sentry's detectors (API keys, tokens, private keys, entropy)
  config        - database passwords in config, debug mode, .env/dump/key files
"""
import os
import re
import subprocess
import time

from ..findings import finding, sort_key
from . import code_patterns, code_python, config, secret_rules

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", "env", "dist", "build", ".tox", ".idea",
             ".vscode", ".mypy_cache", ".pytest_cache", "vendor", "bower_components", ".next", "coverage"}
BINARY = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar", ".woff",
          ".woff2", ".ttf", ".eot", ".mp4", ".mp3", ".so", ".dll", ".exe", ".pyc", ".class", ".jar", ".lock", ".svg"}
MAX_BYTES = 2_000_000
# Folders whose code does not run in production. Mistakes there matter less
# (except secrets, which are real wherever they are written).
TEST_DIR = re.compile(r"(^|/)(tests?|spec|specs|__tests__|samples?|examples?|fixtures?|demo|docs?|lab|mocks?)(/|$)|"
                      r"(^|/)test_[^/]*\.py$|[^/]*_test\.(py|go)$|\.(test|spec)\.[jt]sx?$", re.I)
DOWNGRADE = {"critical": "medium", "high": "low", "medium": "low", "low": "info", "info": "info"}

SECRET_SEVERITY = {"private_key_block": "critical", "aws_access_key_id": "high", "aws_secret_access_key": "critical",
                   "github_token": "high", "github_fine_grained_pat": "high", "slack_token": "high",
                   "slack_webhook": "medium", "google_api_key": "high", "stripe_live_key": "critical",
                   "stripe_test_key": "low", "twilio_api_key": "high", "jwt": "medium",
                   "generic_assignment": "medium", "high_entropy_assignment": "low"}
SECRET_NAMES = {"private_key_block": "Private key", "aws_access_key_id": "AWS access key", "aws_secret_access_key":
                "AWS secret key", "github_token": "GitHub token", "github_fine_grained_pat": "GitHub token",
                "slack_token": "Slack token", "slack_webhook": "Slack webhook URL", "google_api_key": "Google API key",
                "stripe_live_key": "Stripe LIVE payment key", "stripe_test_key": "Stripe test key",
                "twilio_api_key": "Twilio API key", "jwt": "JSON Web Token", "generic_assignment": "Password / API key",
                "high_entropy_assignment": "Random-looking secret value"}
PY_SEVERITY = {"sql_injection": "high", "command_injection": "critical", "path_traversal": "high",
               "weak_hash": "medium", "insecure_deserialization": "high"}
PY_TITLES = {"sql_injection": "SQL query built from variables (Python)",
             "command_injection": "Shell command built from variables (Python)",
             "path_traversal": "File path taken from variable data (Python)",
             "weak_hash": "Password hashed with MD5/SHA-1 (Python)",
             "insecure_deserialization": "Untrusted data deserialized (Python)"}
PY_WHY = {"sql_injection": "If the variable comes from the user, an attacker can change the SQL and read or modify the database.",
          "command_injection": "If the variable comes from the user, an attacker can run any command on the server.",
          "path_traversal": "With ../ in the input, an attacker can read or delete files outside the intended folder.",
          "weak_hash": "MD5/SHA-1 password hashes are cracked by the billion per second on a GPU.",
          "insecure_deserialization": "Unpickling or loading YAML from untrusted data can run attacker code."}


def redact(secret):
    return secret[:2] + "..." if len(secret) <= 8 else secret[:4] + "..." + secret[-4:]


def secret_findings(line, where, no, in_history=False, still_present=None):
    out, caught = [], set()
    hits = [(n, s, None) for n, _c, s in secret_rules.find_regex_secrets(line)]
    for n, _c, v, ent in secret_rules.find_entropy_secrets(line):
        hits.append((n, v, ent))
    for name, value, ent in hits:
        if value in caught or (still_present and still_present(value)):
            continue  # in history mode: still in the current file = already reported there
        caught.add(value)
        sev = SECRET_SEVERITY.get(name, "medium")
        label = SECRET_NAMES.get(name, name)
        if in_history:
            out.append(finding(sev, "secret_history", f"{label} found in git history",
                               "The secret was committed in the past. Deleting the line later does not remove it: anyone "
                               "who clones the repository can still read it in the history.",
                               "Treat it as leaked: revoke/rotate it now, then clean the history (git filter-repo) if needed.",
                               where, no, f"{redact(value)}"))
        else:
            out.append(finding(sev, "secret", f"{label} written in the code",
                               "Anyone who can see this code (a colleague, a leaked repository, a deployed JavaScript file) "
                               "can use this credential.",
                               "Move it to an environment variable or secret manager, and rotate (replace) the key.",
                               where, no, redact(value) + (f" (entropy {ent:.1f})" if ent else "")))
    return out


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            path = os.path.join(dirpath, name)
            yield path, os.path.relpath(path, root).replace("\\", "/")


def scan_file(path, rel):
    found = []
    for no, cat, sev, title, why, fix, ev in config.scan_name(rel):
        found.append(finding(sev, cat, title, why, fix, rel, no, ev, "confirmed"))
    ext = os.path.splitext(path)[1].lower()
    if ext in BINARY:
        return found
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return found
        with open(path, encoding="utf-8", errors="ignore") as f:
            text = f.read()
    except OSError:
        return found
    if "\x00" in text[:4000]:  # binary file (e.g. an SQLite database)
        return found
    lang = code_patterns.EXT.get(ext)
    if lang == "py":
        try:
            for no, cat, reason, fix in code_python.check_source(text, rel):
                found.append(finding(PY_SEVERITY.get(cat, "medium"), cat, PY_TITLES.get(cat, cat),
                                     PY_WHY.get(cat, "") + f" Detected: {reason}.", fix, rel, no,
                                     text.splitlines()[no - 1].strip() if no <= len(text.splitlines()) else ""))
        except (SyntaxError, ValueError, RecursionError):
            pass
    if lang:
        for no, cat, sev, title, why, fix, ev in code_patterns.scan_text(text, lang):
            found.append(finding(sev, cat, title, why, fix, rel, no, ev))
    config_lines = set()
    template = rel.endswith((".example", ".sample", ".template", ".dist"))
    for no, cat, sev, title, why, fix, ev in config.scan_text(text, template):
        found.append(finding(sev, cat, title, why, fix, rel, no, ev, "confirmed" if cat != "debug_mode" else "likely"))
        if cat in ("db_credentials", "secret"):
            config_lines.add(no)
    if not rel.endswith((".example", ".sample", ".template", ".dist")):
        for no, line in enumerate(text.splitlines(), 1):
            if no in config_lines or len(line) > 4000:
                continue  # already reported more precisely as a database password / SECRET_KEY
            found += secret_findings(line, rel, no)
    return found


def scan_history(root):
    """Secrets in every line ever added to the git history (secret-sentry's method)."""
    try:
        out = subprocess.run(["git", "log", "-p", "--all", "--no-color", "--unified=0"], cwd=root,
                             capture_output=True, text=True, errors="ignore", timeout=300)
    except (OSError, subprocess.SubprocessError):
        return [], "git is not installed or timed out"
    if out.returncode != 0:
        return [], "not a git repository"
    found, sha, current = [], "?", "?"
    cache = {}

    def still_present(value):
        if current not in cache:
            try:
                with open(os.path.join(root, *current.split("/")), encoding="utf-8", errors="ignore") as f:
                    cache[current] = f.read()
            except OSError:
                cache[current] = ""
        return value in cache[current]
    for raw in out.stdout.splitlines():
        if raw.startswith("commit "):
            sha = raw.split()[1][:10]
        elif raw.startswith("+++ b/"):
            current = raw[6:]
        elif raw.startswith("+") and not raw.startswith("+++"):
            found += secret_findings(raw[1:], f"commit {sha}: {current}", None, in_history=True, still_present=still_present)
    return found, ""


def soften_test_code(findings):
    """Code in tests/, samples/, examples/... is not what users run: lower its severity."""
    for f in findings:
        if f["category"] not in ("secret", "secret_history", "db_credentials", "sensitive_file") and TEST_DIR.search(f["where"]):
            f["severity"] = DOWNGRADE[f["severity"]]
            f["confidence"] = "test/sample code"
            f["why"] += " (Found in test or sample code, which normally does not run in production.)"


def scan_project(root, history=False, strict=False):
    """Scan a folder. Returns {"meta": ..., "findings": [...]}.
    strict=True keeps full severity for test/sample code."""
    start = time.time()
    root = os.path.abspath(root)
    findings, n_files, langs = [], 0, {}
    for path, rel in iter_files(root):
        n_files += 1
        lang = code_patterns.EXT.get(os.path.splitext(path)[1].lower())
        if lang:
            langs[lang] = langs.get(lang, 0) + 1
        findings += scan_file(path, rel)
    note = ""
    if history:
        hist, note = scan_history(root)
        findings += hist
    if not strict:
        soften_test_code(findings)
    findings.sort(key=sort_key)
    return {"meta": {"mode": "inside", "target": root, "files": n_files, "languages": langs, "history": history,
                     "history_note": note, "seconds": round(time.time() - start, 1)}, "findings": findings}

"""Template engine - Xlook's version of nuclei.

A "template" is a small JSON file that describes one check as DATA, not code:
send a request, then decide if the answer matches. Anyone can add a check by
dropping a .json file in a templates folder - no Python needed.

Template shape (see xlook/outside/templates/*.json for real ones):

    {
      "id": "exposed-env-file",
      "severity": "high",              # critical/high/medium/low/info
      "category": "exposed_file",      # maps to a CWE in findings.py
      "title": "Environment file (.env) is reachable",
      "why":  "...what it means...",
      "fix":  "...how to fix...",
      "request": { "path": "/.env", "method": "GET" },
      "matchers_condition": "and",     # and / or  (default: and)
      "matchers": [
        { "type": "status", "status": [200] },
        { "type": "word", "part": "body", "words": ["DB_", "SECRET"], "condition": "or" },
        { "type": "regex", "part": "body", "regex": "^[A-Z0-9_]+=" }
      ]
    }

Matcher types: status (status codes), word (substring in body/header/all),
regex (pattern in body/header/all). Add "negative": true to require the OPPOSITE.
Every request is scope-checked and rate-paced like any other, and the engine
calibrates against a random path so a "200 to everything" site does not cause
false alarms.
"""
import json
import os
import re
import uuid
from urllib.parse import urljoin, urlparse

from ..findings import finding

BUILTIN_DIR = os.path.join(os.path.dirname(__file__), "templates")


def load_templates(extra_dir=None):
    """Load built-in templates, plus the user's own folder if given."""
    templates, errors = [], []
    for folder in [BUILTIN_DIR] + ([extra_dir] if extra_dir else []):
        if not folder or not os.path.isdir(folder):
            if extra_dir and folder == extra_dir:
                errors.append(f"templates folder not found: {extra_dir}")
            continue
        for name in sorted(os.listdir(folder)):
            if not name.endswith(".json"):
                continue
            try:
                with open(os.path.join(folder, name), encoding="utf-8") as f:
                    t = json.load(f)
                _validate(t)
                templates.append(t)
            except (ValueError, KeyError) as e:
                errors.append(f"{name}: {e}")
    return templates, errors


def _validate(t):
    for key in ("id", "severity", "category", "title", "request", "matchers"):
        if key not in t:
            raise KeyError(f"missing '{key}'")
    if "path" not in t["request"]:
        raise KeyError("request.path missing")
    for m in t["matchers"]:
        if m.get("type") not in ("status", "word", "regex"):
            raise ValueError(f"bad matcher type {m.get('type')}")
        if m["type"] == "regex":
            re.compile(m["regex"])


def _part(resp, part):
    if part == "header":
        return "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    if part == "all":
        return resp.body + "\n" + "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
    return resp.body


def _match_one(m, resp):
    if m["type"] == "status":
        res = resp.status in m["status"]
    elif m["type"] == "word":
        text = _part(resp, m.get("part", "body"))
        words = m["words"]
        res = (all if m.get("condition", "or") == "and" else any)(w in text for w in words)
    else:  # regex
        res = re.search(m["regex"], _part(resp, m.get("part", "body")) or "", re.I) is not None
    return (not res) if m.get("negative") else res


def evaluate(template, resp):
    """True if the response matches the template's matchers."""
    if resp is None or resp.status is None:
        return False
    results = [_match_one(m, resp) for m in template["matchers"]]
    return all(results) if template.get("matchers_condition", "and") == "and" else any(results)


def run(client, inventory, extra_dir=None, log=None):
    log = log or (lambda *a: None)
    templates, errors = load_templates(extra_dir)
    for e in errors:
        log(f"      template error: {e}")
    if not templates:
        return [], 0

    origins = sorted({f"{urlparse(r.final_url).scheme}://{urlparse(r.final_url).netloc}/" for r in inventory["pages"]})
    # Build the set of unique URLs the templates want, per origin.
    url_to_templates = {}
    for origin in origins:
        for t in templates:
            url = urljoin(origin, t["request"]["path"])
            if client.scope.allows(url)[0]:
                url_to_templates.setdefault(url, []).append(t)

    # Calibrate per origin: if a random path returns 200, skip body-200 templates there.
    bad_404 = set()
    for origin in origins:
        marker = client.get(urljoin(origin, f"xlook-{uuid.uuid4().hex}.nope"))
        if marker.status == 200:
            bad_404.add(origin)

    responses = {r.url: r for r in client.get_many(list(url_to_templates))}
    out, used = [], 0
    for url, tmpls in url_to_templates.items():
        resp = responses.get(url)
        origin = f"{urlparse(url).scheme}://{urlparse(url).netloc}/"
        for t in tmpls:
            if origin in bad_404 and any(m["type"] == "status" and 200 in m.get("status", []) for m in t["matchers"]):
                continue
            used += 1
            if evaluate(t, resp):
                ev = (resp.body[:60] if t.get("evidence_part", "body") == "body"
                      else resp.header(t.get("evidence_part", ""))).replace("\n", " ")
                out.append(finding(t["severity"], t["category"], t["title"], t.get("why", ""), t.get("fix", ""),
                                  url, evidence=ev, confidence="confirmed"))
                log(f"      template '{t['id']}' matched {url}")
    return out, used

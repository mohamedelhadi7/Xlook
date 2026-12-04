"""Persistence and an audit trail.

Two things a serious assessment needs:

  project store : save the scan (scope, findings, discovered endpoints) to a
                  folder so you can stop and come back, compare runs, or attach
                  the raw data to a report. Saved as JSON.
  audit trail   : a timestamped log of what Xlook did and decided - every scope
                  decision, every phase, every finding. This is how you PROVE,
                  to a program or to yourself, that the tool stayed inside scope
                  and behaved. Written as JSON Lines (one event per line).

Both are plain files, no database.
"""
import json
import os
import threading
import time
from datetime import datetime, timezone


class Audit:
    """Append-only, timestamped record of the assessment's actions."""
    def __init__(self, path=None):
        self.path = path
        self.events = []
        self._lock = threading.Lock()
        if path:
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
            self._fh = open(path, "a", encoding="utf-8")
        else:
            self._fh = None

    def record(self, kind, **data):
        event = {"time": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": kind, **data}
        with self._lock:
            self.events.append(event)
            if self._fh:
                self._fh.write(json.dumps(event) + "\n")
                self._fh.flush()
        return event

    def close(self):
        if self._fh:
            self._fh.close()
            self._fh = None


def save_project(folder, result, scope_rules=None):
    """Write the scan result + metadata to a project folder for resume/compare."""
    os.makedirs(folder, exist_ok=True)
    data = {
        "saved": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "meta": result["meta"],
        "scope": scope_rules or [],
        "endpoints": sorted(result.get("inventory", {}).get("params", {}).keys()),
        "findings": result["findings"],
    }
    path = os.path.join(folder, "project.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)
    return path


def load_project(folder):
    path = os.path.join(folder, "project.json")
    if not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def diff_findings(old, new):
    """Compare a previous project's findings with a new scan: what's new/gone.
    Findings are matched by (category, where, title)."""
    def key(f):
        return (f["category"], f.get("where", ""), f["title"])
    old_keys = {key(f) for f in (old or {}).get("findings", [])}
    new_keys = {key(f) for f in new["findings"]}
    added = [f for f in new["findings"] if key(f) not in old_keys]
    gone = [f for f in (old or {}).get("findings", []) if key(f) not in new_keys]
    return {"new": added, "resolved": gone}

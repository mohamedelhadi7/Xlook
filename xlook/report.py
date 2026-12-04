"""Reports: a self-contained HTML page for humans, JSON for machines.

Same look and logic as NetScan: plain-language summary first, the five most
urgent fixes, then every finding grouped by file (inside) or URL (outside).
Everything that comes from the scanned code or site is HTML-escaped.
"""
import json
from html import escape as e

from .findings import SEVERITIES, score, sort_key

SEV_COLORS = {"critical": "#c0392b", "high": "#e74c3c", "medium": "#e67e22", "low": "#f1c40f", "info": "#5dade2"}
GRADE_COLORS = {"A": "#2ecc71", "B": "#8bc34a", "C": "#f1c40f", "D": "#e67e22", "F": "#e74c3c"}

PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Xlook report</title><style>
body{font-family:system-ui,Segoe UI,Arial,sans-serif;background:#0f1722;color:#dfe6ee;margin:0;padding:24px;line-height:1.5}
h1{margin:0 0 4px}h2{margin-top:36px;border-bottom:1px solid #2a3646;padding-bottom:6px}
.muted{color:#8a99ab;font-size:14px}.cards{display:flex;gap:12px;flex-wrap:wrap;margin:18px 0}
.card{background:#182330;border-radius:10px;padding:14px 20px;min-width:110px}.card b{display:block;font-size:26px}
.box{background:#182330;border-radius:10px;padding:16px 20px;margin:14px 0}
.grade{float:right;font-size:22px;font-weight:700;border-radius:8px;padding:2px 14px;color:#0f1722}
.f{border-left:4px solid;padding:6px 12px;margin:8px 0;background:#131c27;border-radius:0 6px 6px 0}
.sev{font-size:11px;font-weight:700;text-transform:uppercase;border-radius:4px;padding:1px 7px;color:#0f1722;margin-right:6px}
.tag{display:inline-block;font-size:11px;border:1px solid #3a4a5e;border-radius:4px;padding:0 6px;margin:0 4px 0 0;color:#a9b8c9}
code,pre{background:#0b1119;border-radius:4px}code{padding:1px 5px}pre{padding:6px 10px;overflow-x:auto;margin:6px 0;font-size:13px}
a{color:#7fb3ff}table{border-collapse:collapse;width:100%}td{padding:5px 10px;border-bottom:1px solid #2a3646;vertical-align:top}
.todo li{margin:8px 0}
</style></head><body>
<h1>Xlook security review</h1>
<div class="muted">__MODE__ &middot; <code>__TARGET__</code> &middot; __DETAILS__</div>
<div class="cards">__CARDS__</div>
<h2>In plain words</h2>__SUMMARY__
<h2>Findings</h2>__GROUPS__
<h2>How to read this report</h2>
<table class="muted">
<tr><td><b>CWE</b></td><td>"Common Weakness Enumeration": the worldwide ID for a <i>type</i> of mistake (CWE-89 = SQL injection). Click it to read the official description and examples.</td></tr>
<tr><td><b>SQL injection</b></td><td>User input becomes part of a database command, so an attacker can rewrite the command: read every table, log in without a password, or delete data. Fixed with parameterized queries.</td></tr>
<tr><td><b>Cross-site scripting (XSS)</b></td><td>User input is placed into a web page without escaping, so it can run JavaScript in other visitors' browsers.</td></tr>
<tr><td><b>Hard-coded secret</b></td><td>A password or key written in the code. Deleting it is not enough: it must be <i>rotated</i> (replaced by a new one), because old copies may exist.</td></tr>
<tr><td><b>Git history</b></td><td>Git keeps every version of every file. A secret removed today is still readable in older commits.</td></tr>
<tr><td><b>Confidence</b></td><td><i>confirmed</i>: the problem is certain (the file exists, the password is there). <i>likely</i>: the code pattern is dangerous; check whether the variable really comes from the user.</td></tr>
<tr><td><b>Grade</b></td><td>A (nothing found) to F (serious problems), from the weighted sum of findings.</td></tr>
</table>
<p class="muted">Secrets are shown masked. A finding is a lead to verify, not proof of an exploitable bug.</p>
</body></html>"""


def counts(findings):
    c = {s: 0 for s in SEVERITIES}
    for f in findings:
        c[f["severity"]] += 1
    return c


def location(f):
    return f["where"] + (f":{f['line']}" if f.get("line") else "")


def finding_html(f):
    color = SEV_COLORS[f["severity"]]
    cwe = (f'<a class="tag" href="https://cwe.mitre.org/data/definitions/{f["cwe"][4:]}.html" target="_blank" '
           f'rel="noopener">{e(f["cwe"])} {e(f["cwe_name"])}</a>') if f.get("cwe") else ""
    ev = f'<pre>{e(f["evidence"])}</pre>' if f.get("evidence") else ""
    verify = (f'<br><span class="muted">How to verify (before you report it):</span> {e(f["verify"])}'
              if f.get("verify") else "")
    status = VALIDATION_STATUS.get(f.get("confidence", ""), e(f.get("confidence", "")))
    vnote = f' - {e(f["validation"])}' if f.get("validation") else ""
    val = f'<br><span class="muted">Validation status:</span> {status}{vnote}'
    return (f'<div class="f" style="border-color:{color}"><span class="sev" style="background:{color}">{f["severity"]}</span>'
            f'<b>{e(f["title"])}</b> <span class="muted">{e(location(f))}</span>'
            f'<div style="margin:3px 0">{cwe}<span class="tag">{e(f.get("confidence", ""))}</span></div>{ev}'
            f'<span class="muted">What it means:</span> {e(f["why"])}<br><span class="muted">What to do:</span> {e(f["fix"])}{val}{verify}</div>')


# Plain-language validation status for the report (your section 7 wording)
VALIDATION_STATUS = {
    "confirmed": "Validated - reproduced with a clean control test",
    "likely": "Suspected - manual verification required",
    "possible": "Observation - unconfirmed, manual verification required",
    "test/sample code": "In test/sample code",
}


def summary_html(result):
    fs = [f for f in result["findings"] if f["severity"] != "info"]
    if not fs:
        return "<p>No problems found. Keep secrets out of the code and review new code the same way.</p>"
    c = counts(fs)
    places = len({f["where"] for f in fs})
    worst = ", ".join(f"<b>{c[s]}</b> {s}" for s in SEVERITIES if c[s])
    kinds = sorted({f["cwe_name"] for f in fs if f.get("cwe_name")})
    text = (f"<p>Xlook found {worst} problem(s) in <b>{places}</b> place(s). "
            f"Types of mistakes: {e(', '.join(kinds))}.</p>")
    items = "".join(f'<li><span class="sev" style="background:{SEV_COLORS[f["severity"]]}">{f["severity"]}</span>'
                    f'{e(f["title"])} <span class="muted">({e(location(f))})</span><br>'
                    f'<span class="muted">Do this:</span> {e(f["fix"])}</li>' for f in sorted(fs, key=sort_key)[:5])
    return text + f'<div class="box todo"><b>Fix these first:</b><ol>{items}</ol></div>'


def groups_html(findings):
    groups = {}
    for f in sorted(findings, key=sort_key):
        groups.setdefault(f["where"].split(":")[0] if f["where"].startswith("commit ") else f["where"], []).append(f)
    out = []
    for where, items in sorted(groups.items(), key=lambda kv: sort_key(kv[1][0])):
        s, g = score(items)
        out.append(f'<div class="box"><span class="grade" style="background:{GRADE_COLORS[g]}">{g}</span>'
                   f'<b style="font-size:17px">{e(where)}</b><div class="muted">{len(items)} finding(s) &middot; risk score {s}/100</div>'
                   + "".join(map(finding_html, items)) + "</div>")
    return "".join(out) or '<div class="muted">Nothing to report.</div>'


def write_html(path, result):
    meta, fs = result["meta"], result["findings"]
    c = counts(fs)
    s, g = score(fs)
    cards = (f'<div class="card"><b style="color:{GRADE_COLORS[g]}">{g}</b>overall grade</div>'
             + "".join(f'<div class="card"><b style="color:{SEV_COLORS[k]}">{c[k]}</b>{k}</div>' for k in SEVERITIES))
    if meta["mode"] == "inside":
        mode = "Inside mode (source code review)"
        langs = ", ".join(f"{n} {k}" for k, n in sorted(meta.get("languages", {}).items()))
        details = (f"{meta['files']} files ({e(langs) or 'no code files'}) &middot; git history "
                   f"{'scanned' if meta.get('history') and not meta.get('history_note') else 'not scanned'} &middot; {meta['seconds']}s")
    else:
        mode = "Outside mode (running website)"
        details = e(meta.get("details", ""))
    html = (PAGE.replace("__MODE__", mode).replace("__TARGET__", e(meta["target"])).replace("__DETAILS__", details)
            .replace("__CARDS__", cards).replace("__SUMMARY__", summary_html(result)).replace("__GROUPS__", groups_html(fs)))
    with open(path, "w", encoding="utf-8") as f:
        f.write(html)


def write_json(path, result):
    with open(path, "w", encoding="utf-8") as f:
        json.dump({"meta": result["meta"], "summary": counts(result["findings"]), "findings": result["findings"]}, f, indent=2)


# Severity -> rough CVSS band, only as a starting point for a report draft.
_CVSS = {"critical": "9.0-10.0 (Critical)", "high": "7.0-8.9 (High)", "medium": "4.0-6.9 (Medium)",
         "low": "0.1-3.9 (Low)", "info": "0.0 (Informational)"}


def report_drafts(result):
    """A ready-to-edit disclosure draft per non-info finding, in the order
    programs expect: title, severity, where, steps, impact, fix. The hunter
    fills in the manual proof-of-concept after verifying."""
    out = ["# Draft vulnerability reports generated by Xlook",
           "# You MUST verify each one by hand and add your own proof before submitting.",
           "# Only submit findings for targets inside the program's scope.\n"]
    worth = [f for f in sorted(result["findings"], key=sort_key) if f["severity"] != "info"]
    for i, f in enumerate(worth, 1):
        out.append(f"""{'=' * 70}
REPORT {i}: {f['title']}
{'=' * 70}
Severity (suggested): {f['severity']} - CVSS {_CVSS[f['severity']]}
Weakness: {f.get('cwe', '')} {f.get('cwe_name', '')}
Affected URL: {f['where']}
Confidence: {f.get('confidence', '')}
Validation status: {VALIDATION_STATUS.get(f.get('confidence', ''), f.get('confidence', ''))}{(' - ' + f['validation']) if f.get('validation') else ''}

Summary:
{f['why']}

Steps to reproduce:
1. Visit the affected URL above.
2. {f.get('verify', 'Confirm the issue manually.')}
3. [ADD YOUR MANUAL PROOF HERE - screenshot / exact request and response].

Evidence observed by the scanner:
{f.get('evidence', '(none)')}

Impact:
[DESCRIBE what an attacker gains - e.g. read the database, run script in a victim's browser.]

Remediation:
{f['fix']}
""")
    return "\n".join(out)


def write_drafts(path, result):
    with open(path, "w", encoding="utf-8") as f:
        f.write(report_drafts(result))


# --- submission-grade Markdown reports -------------------------------------------------------
# A suggested CVSS 3.1 base vector per issue type. It is a STARTING POINT keyed to the
# vulnerability class; the hunter adjusts it to the impact they actually proved.
CVSS_BY_CATEGORY = {
    "sql_error":          ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
    "command_injection":  ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
    "template_injection": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
    "xxe":                ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "High"),
    "ssrf":               ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "High"),
    "path_traversal":     ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "High"),
    "secret":             ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "High"),
    "xss":                ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Medium"),
    "reflected_input":    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1, "Medium"),
    "crlf":               ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:L/A:N", 6.1, "Medium"),
    "host_header":        ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", 5.4, "Medium"),
    "open_redirect":      ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N", 4.7, "Medium"),
    "info_leak":          ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3, "Medium"),
    "cookie":             ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N", 3.1, "Low"),
}
CVSS_BY_SEVERITY = {
    "critical": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8, "Critical"),
    "high":     ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", 7.5, "High"),
    "medium":   ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", 5.3, "Medium"),
    "low":      ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 3.1, "Low"),
}


def cvss_for(f):
    """Return (vector, base_score, label) for a finding - category first, then severity."""
    return CVSS_BY_CATEGORY.get(f["category"]) or CVSS_BY_SEVERITY.get(f["severity"], ("", 0.0, f["severity"]))


# True, general impact per class - a starter the hunter tightens to their proof.
IMPACT_HINT = {
    "sql_error": "An attacker can read, change or delete any data in the database, and depending on the setup bypass "
                 "the login entirely or run commands on the server.",
    "command_injection": "An attacker can run operating-system commands on the server - typically full control of the "
                         "host (read/change any data, install a backdoor, pivot into the internal network).",
    "template_injection": "Server-side template injection usually leads to remote code execution - full control of the "
                          "application server.",
    "xss": "An attacker can run JavaScript in a victim's browser: steal their session, act as them, or alter the page.",
    "reflected_input": "An attacker can run JavaScript in a victim's browser: steal their session, act as them, or alter "
                       "the page.",
    "ssrf": "An attacker can make the server send requests to internal systems or cloud metadata endpoints that are not "
            "reachable from the internet.",
    "xxe": "An attacker can read local files on the server and may reach internal network services.",
    "path_traversal": "An attacker can read files outside the web root - configuration, credentials or source code.",
    "open_redirect": "An attacker can craft a trusted-looking link that sends victims to a malicious site (phishing, "
                     "token theft).",
    "secret": "The exposed secret can be used to access the associated service directly, as that service's owner.",
    "info_leak": "Leaked detail helps an attacker target the system; account enumeration lets them build a list of valid "
                 "users for password attacks.",
    "misconfiguration": "Impact depends on the specific control: for broken access control, an attacker reaches data or "
                        "actions meant for other users or administrators.",
}


def finding_markdown(f, n):
    vector, score_v, label = cvss_for(f)
    status = VALIDATION_STATUS.get(f.get("confidence", ""), f.get("confidence", ""))
    vnote = f" - {f['validation']}" if f.get("validation") else ""
    impact = IMPACT_HINT.get(f["category"], "State exactly what an attacker gains, tied to your proof below.")
    cwe = (f"{f['cwe']} {f['cwe_name']}".strip() or "-")
    ev = f.get("evidence") or "(none)"
    return f"""## Finding {n}: {f['title']}

| | |
|---|---|
| **Severity** | {f['severity'].capitalize()} |
| **CVSS 3.1** | {score_v} ({label}) &middot; `{vector}` |
| **Weakness** | {cwe} |
| **Affected** | `{f['where']}` |
| **Validation** | {status}{vnote} |

### Summary
{f['why']}

### Steps to reproduce
1. Visit the affected URL: `{f['where']}`
2. {f.get('verify', 'Confirm the issue manually.')}
3. **[Add your manual proof here - the exact request and the response, or a screenshot.]**

### Evidence observed by the scanner
```
{ev}
```

### Impact
{impact}

**[Tie this to your proof above - state exactly what you were able to read, change or do.]**

### Remediation
{f['fix']}
"""


def report_markdown(result):
    from datetime import datetime, timezone
    meta = result["meta"]
    fs = result["findings"]
    c = counts(fs)
    _, g = score(fs)
    worth = [f for f in sorted(fs, key=sort_key) if f["severity"] != "info"]

    head = [f"# Xlook security report",
            "",
            f"**Target:** `{meta.get('target', '')}`  ",
            f"**Mode:** {'Source code review' if meta.get('mode') == 'inside' else 'Running website'}  ",
            f"**Scan date:** {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}  ",
            f"**Tool:** Xlook" + (f" {meta['tool_version']}" if meta.get("tool_version") else "") + "  "]
    if meta.get("scope"):
        head.append(f"**Scope tested:** {', '.join(meta['scope'])}  ")
    head += ["",
             "## Summary",
             "",
             f"Overall grade: **{g}**. "
             + ", ".join(f"{c[s]} {s}" for s in SEVERITIES if c[s]) + ".",
             "",
             "> Each finding below is a lead Xlook verified as far as a scanner safely can. Before you submit, confirm it "
             "by hand and fill in the **[bracketed]** proof and impact. Only submit findings for targets inside the "
             "program's scope.",
             ""]
    if not worth:
        head.append("_No non-informational findings._")
    body = [finding_markdown(f, i) for i, f in enumerate(worth, 1)]
    return "\n".join(head) + "\n" + "\n---\n\n".join(body)


def write_markdown(path, result):
    with open(path, "w", encoding="utf-8") as f:
        f.write(report_markdown(result))


def write_finding_files(folder, result):
    """One paste-ready Markdown file per non-info finding, for programs that take one report at a time."""
    import os
    os.makedirs(folder, exist_ok=True)
    worth = [f for f in sorted(result["findings"], key=sort_key) if f["severity"] != "info"]
    written = []
    for i, f in enumerate(worth, 1):
        slug = "".join(ch if ch.isalnum() else "-" for ch in f["category"])[:30]
        name = f"{i:02d}-{slug}.md"
        p = os.path.join(folder, name)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("# Xlook finding\n\n" + finding_markdown(f, i))
        written.append(p)
    return written

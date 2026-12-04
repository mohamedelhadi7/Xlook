"""The shape of one finding, shared by inside and outside mode.

Same idea as in NetScan: severity, title, what it means (why), what to do (fix),
plus *where* it is (a file and line in inside mode, a URL in outside mode).
"""

SEVERITIES = ["critical", "high", "medium", "low", "info"]
WEIGHTS = {"critical": 40, "high": 25, "medium": 10, "low": 3, "info": 0}

# CWE = "Common Weakness Enumeration": the worldwide ID for a *type* of bug
# (CVE is for one bug in one product; CWE is for the kind of mistake).
CWE = {
    "sql_injection": ("CWE-89", "SQL injection"),
    "command_injection": ("CWE-78", "OS command injection"),
    "path_traversal": ("CWE-22", "Path traversal"),
    "code_injection": ("CWE-94", "Code injection"),
    "template_injection": ("CWE-1336", "Server-side template injection"),
    "xss": ("CWE-79", "Cross-site scripting"),
    "file_inclusion": ("CWE-98", "File inclusion"),
    "weak_hash": ("CWE-916", "Weak password hashing"),
    "insecure_deserialization": ("CWE-502", "Insecure deserialization"),
    "secret": ("CWE-798", "Hard-coded credentials"),
    "secret_history": ("CWE-798", "Hard-coded credentials (in git history)"),
    "db_credentials": ("CWE-798", "Database password in code or config"),
    "debug_mode": ("CWE-489", "Debug mode left on"),
    "sensitive_file": ("CWE-538", "Sensitive file in the project"),
    "misconfiguration": ("CWE-16", "Security misconfiguration"),
    # outside mode (running website)
    "exposed_file": ("CWE-538", "Sensitive file exposed on the web server"),
    "exposed_panel": ("CWE-284", "Admin / database panel reachable"),
    "missing_header": ("CWE-693", "Missing security header"),
    "cookie": ("CWE-614", "Insecure cookie"),
    "tls": ("CWE-326", "Weak transport security"),
    "info_leak": ("CWE-200", "Information disclosure"),
    "version_disclosure": ("CWE-200", "Software version disclosed"),
    "directory_listing": ("CWE-548", "Directory listing enabled"),
    "reflected_input": ("CWE-79", "Reflected cross-site scripting"),
    "sql_error": ("CWE-89", "SQL injection"),
    "open_redirect": ("CWE-601", "Open redirect"),
    "cors": ("CWE-942", "Permissive CORS policy"),
}


def finding(severity, category, title, why, fix, where, line=None, evidence="", confidence="likely"):
    """`where` = file path (inside) or URL (outside); `evidence` = short, redacted snippet."""
    cwe = CWE.get(category, ("", ""))
    return {"severity": severity, "category": category, "cwe": cwe[0], "cwe_name": cwe[1], "title": title,
            "why": why, "fix": fix, "where": where, "line": line, "evidence": evidence[:160], "confidence": confidence}


def score(findings):
    """Risk score and grade. Findings in test/sample code are listed but not counted."""
    s = min(100, sum(WEIGHTS[f["severity"]] for f in findings if f.get("confidence") != "test/sample code"))
    grade = "A" if s == 0 else "B" if s < 10 else "C" if s < 25 else "D" if s < 50 else "F"
    return s, grade


def sort_key(f):
    return (SEVERITIES.index(f["severity"]), f["where"], f["line"] or 0)

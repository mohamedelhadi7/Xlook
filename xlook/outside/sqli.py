"""SQL-injection detection - the core of the bug hunter.

Three techniques, strongest signal first. All of them only DETECT that a spot is
injectable; none extract data from the database.

  error-based  : send characters that break SQL ( '  "  ')  ';  \\ ) and look for
                 a database error message in the response.
  boolean-blind: send a condition that is always TRUE and one that is always
                 FALSE. If the TRUE page looks like the normal page and the FALSE
                 page looks different, the input is changing the query -> injectable.
  time-blind   : send a condition that tells the database to pause (SLEEP). If the
                 response is delayed by about that long (and the normal request is
                 not), the input reaches SQL. Confirmed a second time to rule out a
                 slow network.

A "carrier" is WHERE the value goes: a URL parameter, a POST field, a JSON value,
a cookie, or a header. The same three techniques run through every carrier, so
Xlook finds injection in places a URL-only scanner misses.
"""
import json
import re
import time
from difflib import SequenceMatcher

SQL_ERRORS = [
    r"SQL syntax.*MySQL", r"You have an error in your SQL syntax", r"check the manual that corresponds to your MySQL",
    r"MySqlException", r"valid MySQL result", r"MySQLSyntaxErrorException", r"com\.mysql\.jdbc",
    r"PostgreSQL.*ERROR", r"pg_query\(\)", r"PG::SyntaxError", r"org\.postgresql\.util\.PSQLException",
    r"SQLite3::", r"sqlite3.OperationalError", r"SQLITE_ERROR", r"\[SQLITE_ERROR\]",
    r"Microsoft SQL Native Client error", r"ODBC SQL Server Driver", r"Unclosed quotation mark after the character string",
    r"System\.Data\.SqlClient\.SqlException", r"ORA-\d{5}", r"Oracle error", r"quoted string not properly terminated",
    r"SQLSTATE\[", r"Warning: mysqli?_",
]
SQL_RE = re.compile("|".join(SQL_ERRORS), re.I)
ERROR_PAYLOADS = ["'", '"', "')", "';", "\\", "'\"`"]

# (true-condition, false-condition). Numeric and string-break variants.
BOOLEAN_PAIRS = [
    ("' AND '1'='1", "' AND '1'='2"),
    ('" AND "1"="1', '" AND "1"="2'),
    (" AND 1=1", " AND 1=2"),
    ("' AND '1'='1'-- -", "' AND '1'='2'-- -"),
    ("') AND ('1'='1", "') AND ('1'='2"),
]
# {seconds} is filled in; several database dialects.
TIME_PAYLOADS = [
    "' AND SLEEP({n})-- -", "'; WAITFOR DELAY '0:0:{n}'-- -", "' AND pg_sleep({n})-- -",
    "\" AND SLEEP({n})-- -", " AND SLEEP({n})", "')) OR SLEEP({n})-- -",
]


def _similar(a, b):
    if not a and not b:
        return 1.0
    return SequenceMatcher(None, a[:4000], b[:4000]).ratio()


def find_sql_error(body):
    m = SQL_RE.search(body or "")
    return m.group(0) if m else None


def detect(send, name, carrier, base_value="1", sleep_seconds=3, log=None):
    """Run the three techniques for one injection point.

    `send(value)` must send `value` in the chosen spot and return a Response
    (status, body, elapsed). `base_value` is the parameter's own normal value
    (e.g. "1" for id=1); payloads are appended to it so blind detection has a
    real baseline page to compare against. Returns a finding dict or None.
    """
    log = log or (lambda *a: None)
    base = send(base_value)
    if base is None or base.status is None:
        return None

    # 1) error-based -----------------------------------------------------
    if not find_sql_error(base.body):
        for p in ERROR_PAYLOADS:
            r = send(base_value + p)
            if r is None:
                continue
            err = find_sql_error(r.body)
            if err:
                return _finding("high", name, carrier, "error-based",
                                f"sending {p!r} produced a database error", err[:120], send, p)

    # 2) boolean-based blind --------------------------------------------
    for true_c, false_c in BOOLEAN_PAIRS:
        rt = send(base_value + true_c)
        rf = send(base_value + false_c)
        if not rt or not rf or rt.status is None or rf.status is None:
            continue
        s_true = _similar(base.body, rt.body)
        s_false = _similar(base.body, rf.body)
        # TRUE looks like the normal page, FALSE clearly differs, the two differ from each other
        if s_true > 0.95 and s_false < 0.9 and _similar(rt.body, rf.body) < 0.9 and rt.status == base.status:
            return _finding("high", name, carrier, "boolean-based blind",
                            f"TRUE condition ({true_c.strip()}) returned the normal page while FALSE ({false_c.strip()}) "
                            "returned a different one", f"true~{s_true:.2f} false~{s_false:.2f}", send, true_c)

    # 3) time-based blind (confirmed) -----------------------------------
    if sleep_seconds <= 0:            # time-based disabled (it is the heavy one)
        return None
    base_t = min(base.elapsed or 1.0, (send(base_value).elapsed or 1.0))
    for p in TIME_PAYLOADS:
        r = send(base_value + p.format(n=sleep_seconds))
        if r is None or r.status is None:
            continue
        if r.elapsed >= base_t + sleep_seconds * 0.8:
            fast = send(base_value + p.format(n=0))        # zero-sleep must be fast
            slow2 = send(base_value + p.format(n=sleep_seconds))   # and it must repeat
            if fast and slow2 and fast.elapsed < base_t + sleep_seconds * 0.5 <= slow2.elapsed:
                return _finding("high", name, carrier, "time-based blind",
                                f"the database paused ~{sleep_seconds}s when asked to ({p.format(n=sleep_seconds).strip()})",
                                f"delay {r.elapsed:.1f}s vs {base_t:.1f}s baseline", send, p.format(n=sleep_seconds))
    return None


def _finding(sev, name, carrier, technique, reason, evidence, send, payload):
    from ..findings import finding
    return finding(sev, "sql_error", f"SQL injection in {carrier} '{name}' ({technique})",
                  f"The {carrier} '{name}' is used in a database query without being safely separated from it: {reason}. "
                  "An attacker could read or change the database. (Detection only - Xlook did not extract any data.)",
                  "Use parameterized queries / prepared statements for this input; never build SQL by joining strings.",
                  getattr(send, "where", name), evidence=f"{technique}: {evidence}", confidence="likely")


# --------------------------------------------------------------- NoSQL (MongoDB)
NOSQL_ERRORS = re.compile(r"MongoError|E11000|BSONError|MongoServerError|CastError.*ObjectId|"
                          r"\$where|unexpected token.*JSON", re.I)


def detect_nosql(send_raw, name, carrier, log=None):
    """A light NoSQL check: operator injection ([$ne]) and a broken-JSON probe.
    send_raw(value) sends the raw value; returns Response."""
    base = send_raw("xlq1")
    if base is None or base.status is None:
        return None
    # operator injection: name[$ne]=xlq1 should behave differently if interpreted as an operator
    op = send_raw({"$ne": "xlq1"}) if carrier == "JSON value" else None
    if op and op.status and op.status != base.status and op.status < 500:
        from ..findings import finding
        return finding("medium", "sql_error", f"Possible NoSQL injection in {carrier} '{name}'",
                      f"Sending a MongoDB operator ($ne) in '{name}' changed the response, which suggests the value is used "
                      "directly in a NoSQL query. (Detection only.)",
                      "Validate and type-check input; reject query operators in user data.",
                      getattr(send_raw, "where", name), evidence="operator $ne changed the response", confidence="likely")
    probe = send_raw("xlq1'\"\\{")
    if probe and NOSQL_ERRORS.search(probe.body or "") and not NOSQL_ERRORS.search(base.body or ""):
        from ..findings import finding
        return finding("medium", "sql_error", f"NoSQL error triggered in {carrier} '{name}'",
                      f"A broken value in '{name}' produced a NoSQL/JSON error, suggesting the input reaches a database query.",
                      "Validate input and use safe query builders.", getattr(send_raw, "where", name),
                      evidence="NoSQL error signature", confidence="likely")
    return None

"""Safe active detection (only runs with --active).

These checks send slightly modified parameter values and look at how the page
answers. They are DETECTION only and non-destructive:

  * reflected input  - send a harmless unique marker, see if it comes back in
                       the page unescaped (a sign of reflected XSS). The marker
                       is inert text, not a working exploit.
  * SQL error        - add a single quote to a parameter; if the page then shows
                       a database error message, the input reaches SQL unsafely.
                       Xlook reads the error. It never extracts data (no UNION,
                       no boolean/blind data exfiltration).
  * open redirect    - set a redirect-looking parameter to a marker host and see
                       if the server sends a Location header to it.

Every finding here is a LEAD to confirm by hand. Xlook writes exactly how to
verify it; it does not prove impact by attacking. This is what bug-bounty
programs ask for, and it keeps testing within the rules.
"""
from urllib.parse import urlencode, urlparse, parse_qsl, urlunparse

from ..findings import finding
from . import cmdinject, sqli, ssrf, webvulns, xxe

MARKER = "xlq7mark9z"       # inert, unique, easy to search for
# A probe containing the characters that matter for HTML/attribute injection.
# If these come back UNescaped, the site is XSS-prone; if escaped, it is safe.
XSS_PROBE = 'xlq7">' + "<i>z"
XSS_DANGER = ('"><i>', "><i>", "<i>")   # literal (unescaped) forms we look for
# Signatures of real database error messages (not just the word "error")
SQL_ERRORS = [
    r"SQL syntax.*MySQL", r"You have an error in your SQL syntax", r"check the manual that corresponds to your MySQL",
    r"MySqlException", r"valid MySQL result", r"PostgreSQL.*ERROR", r"pg_query\(\)", r"PG::SyntaxError",
    r"org\.postgresql\.util\.PSQLException", r"SQLite3::", r"sqlite3.OperationalError", r"SQLITE_ERROR",
    r"Microsoft SQL Native Client error", r"ODBC SQL Server Driver", r"Unclosed quotation mark after the character string",
    r"ORA-\d{5}", r"Oracle error", r"quoted string not properly terminated",
]
import re as _re
SQL_RE = _re.compile("|".join(SQL_ERRORS), _re.I)


def _set_param(url, name, value):
    p = urlparse(url)
    qs = parse_qsl(p.query, keep_blank_values=True)
    qs = [(k, value if k == name else v) for k, v in qs]
    return urlunparse(p._replace(query=urlencode(qs)))


def _params_to_test(inventory):
    """Yield (url_with_query, param_name) for every GET parameter found."""
    for url, names in inventory["params"].items():
        for resp in inventory["pages"]:
            pr = urlparse(resp.final_url)
            if f"{pr.scheme}://{pr.netloc}{pr.path}" == url and pr.query:
                for name in names:
                    yield resp.final_url, name
                break
        else:
            # no fetched page carried the query: build one
            if names:
                built = url + "?" + urlencode({n: "1" for n in names})
                for name in names:
                    yield built, name


def check_reflection(client, url, name):
    test = _set_param(url, name, XSS_PROBE)
    resp = client.get(test)
    if not resp.status or not resp.body:
        return None
    body = resp.body
    # Only a finding if the dangerous characters come back UNescaped. If the site
    # returned &lt;i&gt; (escaped), it is doing the right thing: no finding.
    unescaped = next((d for d in XSS_DANGER if d in body), None)
    if not unescaped:
        return None
    at = body.find(unescaped)
    ctx = body[max(0, at - 20): at + len(unescaped) + 10]
    return finding("medium", "reflected_input", f"Parameter '{name}' is reflected without escaping (possible XSS)",
                  f"When '{name}' was set to a value containing < > \" , those characters came back unchanged in the HTML of "
                  f"{url}. That means an attacker can inject HTML/JavaScript that runs in a victim's browser (reflected XSS).",
                  "HTML-encode user input on output (e.g. htmlspecialchars / template auto-escaping) and add a Content-Security-Policy.",
                  test, evidence=f"...{ctx}...", confidence="likely")


def check_open_redirect(client, url, name):
    if name.lower() not in ("next", "url", "redirect", "redirect_uri", "return", "returnurl", "r", "u", "dest",
                            "destination", "continue", "goto", "to", "out", "link", "target"):
        return None
    resp = client.get(_set_param(url, name, f"https://{MARKER}.example.net/"), allow_redirect=False)
    loc = resp.header("location")
    if resp.status in (301, 302, 303, 307, 308) and MARKER in loc and loc.startswith(("http://", "https://", "//")):
        return finding("medium", "open_redirect", f"Open redirect via '{name}'",
                      f"{url} sent the browser to an outside address supplied in '{name}'. Attackers use open redirects to make "
                      "phishing links look like they belong to the trusted site.",
                      "Only redirect to paths on your own site, or check the target against an allow-list.",
                      _set_param(url, name, f"https://{MARKER}.example.net/"), evidence=f"Location: {loc[:80]}",
                      confidence="likely")
    return None


def _value_of(url, name):
    for k, v in parse_qsl(urlparse(url).query, keep_blank_values=True):
        if k == name and v:
            return v
    return "1"


def _carrier_query(client, url, name):
    def send(value):
        return client.get(_set_param(url, name, value))
    send.where = _set_param(url, name, "...")
    return send


def _carrier_post(client, form, field):
    action = form["action"]
    fields = {i["name"]: "xlq1" for i in form["inputs"] if i.get("name")}

    def send(value):
        data = dict(fields)
        data[field] = value
        return client.get(action, method="POST", body=urlencode(data),
                          headers={"Content-Type": "application/x-www-form-urlencoded"})
    send.where = action
    return send


def _carrier_header(client, url, header):
    def send(value):
        return client.get(url, headers={header: value})
    send.where = f"{url} (header {header})"
    return send


def _carrier_cookie(client, url, cookie):
    def send(value):
        return client.get(url, headers={"Cookie": f"{cookie}={value}"})
    send.where = f"{url} (cookie {cookie})"
    return send


INJECTABLE_HEADERS = ["User-Agent", "Referer", "X-Forwarded-For", "X-Forwarded-Host"]


def run(client, inventory, do_time=False, do_headers=False, listener=None, max_points=400,
        validate=True, profile=None, log=None):
    """max_points caps how many distinct (endpoint-shape, parameter) pairs get
    actively tested, so a huge site cannot explode into millions of requests.

    validate: re-confirm each raw finding with a control test before trusting it
    (drops false positives). profile: a validate.Profile of the host's quirks."""
    from .normalize import template
    log = log or (lambda *a: None)
    out, tested = [], set()
    points = 0

    def accept(f, confirm=None):
        """Validate a raw finding, then keep it (unless the control proves it false)."""
        if f is None:
            return
        if validate and confirm is not None:
            try:
                state, note = confirm()
            except Exception:  # noqa: BLE001
                state, note = "possible", "validation could not run"
            from . import validate as _v
            f = _v._apply(f, state, note)
            if f is None:
                log(f"      dropped false positive: {note}")
                return
        out.append(f)

    # --- URL parameters: reflection, open redirect, and full SQLi ---
    for url, name in _params_to_test(inventory):
        key = (template(url), name)          # one test per endpoint-SHAPE + param, not per URL
        if key in tested:
            continue
        tested.add(key)
        points += 1
        if points > max_points:
            log(f"      reached max injection points ({max_points}); stopping active tests (raise with --max-points)")
            break
        from . import validate as _v
        confirmers = {
            check_reflection: lambda: _v.confirm_reflection(client, url, name),
            check_open_redirect: lambda: _v.confirm_open_redirect(client, url, name),
            webvulns.check_path_traversal: lambda: _v.confirm_traversal(client, url, name),
            webvulns.check_ssti: lambda: _v.confirm_ssti(client, url, name),
            webvulns.check_crlf: None,       # header injection: the single probe is already conclusive
        }
        for check, confirm in confirmers.items():
            try:
                f = check(client, url, name)
            except Exception:  # noqa: BLE001
                f = None
            if f:
                log(f"      {f['category']}: {name} @ {url.split('?')[0]}")
                accept(f, confirm)
        send = _carrier_query(client, url, name)
        f = _safe(sqli.detect, send, name, "URL parameter", do_time, log, base_value=_value_of(url, name))
        if f:
            log(f"      SQLi ({f['evidence'].split(':')[0]}): {name} @ {url.split('?')[0]}")
            tech = f["evidence"].split(":")[0]
            accept(f, lambda s=send, t=tech: _v.confirm_sqli(s, t, _value_of(url, name)))
        try:
            f = cmdinject.detect(send, name, "URL parameter", base_value=_value_of(url, name),
                                 listener=listener, sleep_seconds=3 if do_time else 0, log=log)
        except Exception:  # noqa: BLE001
            f = None
        if f:
            log(f"      command injection ({f['evidence'].split(':')[0]}): {name} @ {url.split('?')[0]}")
            accept(f)       # OOB/timing already confirm it
        try:
            f = ssrf.check_param(client, url, name, _value_of(url, name), listener=listener)
        except Exception:  # noqa: BLE001
            f = None
        if f:
            log(f"      SSRF {f['confidence']}: {name} @ {url.split('?')[0]}")
            accept(f)       # SSRF is OOB-confirmed already (or flagged info-only)

    # --- POST form fields ---
    for form in inventory.get("forms", []):
        if form.get("method") != "post":
            continue
        for inp in form["inputs"]:
            field = inp.get("name")
            if not field or inp.get("type") in ("submit", "hidden", "csrf"):
                continue
            psend = _carrier_post(client, form, field)
            f = _safe(sqli.detect, psend, field, "POST field", do_time, log)
            if f:
                log(f"      SQLi in POST field {field} @ {form['action']}")
                from . import validate as _v
                accept(f, lambda s=psend, t=f["evidence"].split(":")[0]: _v.confirm_sqli(s, t, "1"))

    # --- headers (optional; many sites log these into a database) ---
    if do_headers and inventory["pages"]:
        page = inventory["pages"][0].final_url
        for h in INJECTABLE_HEADERS:
            f = _safe(sqli.detect, _carrier_header(client, page, h), h, "header", do_time, log)
            if f:
                out.append(f)
                log(f"      SQLi in header {h}")

    # --- SSRF via headers, and XXE on candidate endpoints (OOB only) ---
    if listener is not None and inventory["pages"]:
        page = inventory["pages"][0].final_url
        f = ssrf.check_headers(client, page, listener)
        if f:
            out.append(f)
            log("      SSRF via header (confirmed)")
    for url in (xxe.candidate_endpoints(inventory) if (listener is not None or True) else []):
        if not client.scope.allows(url)[0]:
            continue
        try:
            f = xxe.check_endpoint(client, url, listener=listener)
        except Exception:  # noqa: BLE001
            f = None
        if f:
            out.append(f)
            log(f"      XXE {f['confidence']}: {url}")

    # --- host-header injection (test the home page of each host) ---
    from urllib.parse import urlparse as _up
    roots = {}
    for p in inventory["pages"]:
        u = _up(p.final_url)
        roots.setdefault(u.netloc, []).append(p.final_url)
    for host, urls in roots.items():
        page = min(urls, key=lambda u: len(_up(u).path))   # the shortest path = closest to the root
        try:
            f = webvulns.check_host_header(client, page)
        except Exception:  # noqa: BLE001
            f = None
        if f:
            out.append(f)
            log("      host-header reflection")
    return out


def _safe(fn, send, name, carrier, do_time, log, base_value="1"):
    try:
        return fn(send, name, carrier, base_value=base_value, sleep_seconds=3 if do_time else 0, log=log)
    except Exception:  # noqa: BLE001 - a check must never crash the scan
        return None

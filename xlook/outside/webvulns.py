"""More active web-vulnerability detectors (all detection-only, --active).

Each sends a crafted value and reads the answer. None extract private data,
write anything, or run commands; they prove a weakness exists, then stop.

  path traversal / LFI : ask for ../../etc/passwd (or Windows win.ini) through a
                         parameter and look for the unmistakable file signature.
  template injection   : send {{7*7}} / ${7*7}; if "49" comes back the server
                         evaluated it (server-side template injection -> often RCE).
  CRLF injection       : smuggle a newline + header; if it appears as a real
                         response header, the input splits the HTTP response.
  host-header injection: send a poisoned Host header; if it is reflected into a
                         link or redirect, password-reset poisoning is possible.
"""
import re
import uuid
from urllib.parse import urlencode, urlparse, parse_qsl, urlunparse

from ..findings import finding

# Signatures that can only come from the real file (not a normal web page)
PASSWD_RE = re.compile(r"root:.*?:0:0:", re.S)
WIN_INI_RE = re.compile(r"\[(?:fonts|extensions|mci extensions)\]", re.I)
TRAVERSAL_PAYLOADS = [
    "../../../../../../etc/passwd", "....//....//....//....//etc/passwd",
    "..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", "/etc/passwd", "..\\..\\..\\..\\windows\\win.ini",
    "..%5c..%5c..%5c..%5cwindows%5cwin.ini", "%2e%2e%2f%2e%2e%2fetc%2fpasswd",
    "../../../../etc/passwd%00",
]

TEMPLATE_PAYLOADS = [("{{7*7}}", "49"), ("${7*7}", "49"), ("#{7*7}", "49"), ("{{7*'7'}}", "7777777"),
                     ("<%= 7*7 %>", "49"), ("${{7*7}}", "49")]

CRLF_HEADER = "X-Xlook-CRLF"


def _set_param(url, name, value):
    p = urlparse(url)
    qs = [(k, value if k == name else v) for k, v in parse_qsl(p.query, keep_blank_values=True)]
    return urlunparse(p._replace(query=urlencode(qs, safe="%")))


def check_path_traversal(client, url, name):
    base = client.get(_set_param(url, name, "xlq1"))
    if base is None or base.status is None:
        return None
    if PASSWD_RE.search(base.body) or WIN_INI_RE.search(base.body):
        return None     # the normal page already contains it -> not our doing
    for p in TRAVERSAL_PAYLOADS:
        r = client.get(_set_param(url, name, p))
        if r is None or not r.body:
            continue
        hit = PASSWD_RE.search(r.body) or WIN_INI_RE.search(r.body)
        if hit:
            return finding("high", "path_traversal", f"Path traversal / file read via '{name}'",
                          f"Setting '{name}' to a path like ../../etc/passwd returned a real system file. An attacker can "
                          "read source code, configuration and secrets from the server. (Detection only - one well-known "
                          "file was read as proof; no private data was taken.)",
                          "Never build a file path from user input; map allowed names to fixed paths and reject '..'.",
                          _set_param(url, name, p), evidence=hit.group(0)[:40], confidence="likely")
    return None


def check_ssti(client, url, name):
    base = client.get(_set_param(url, name, "xlq1"))
    if base is None or base.status is None:
        return None
    marker = "xlq" + uuid.uuid4().hex[:4]
    for payload, expect in TEMPLATE_PAYLOADS:
        r = client.get(_set_param(url, name, marker + payload))
        if r is None or not r.body:
            continue
        # the math result must appear, but the raw payload must NOT (that would just be reflection)
        if (marker + expect) in r.body and (marker + payload) not in r.body:
            return finding("high", "template_injection", f"Server-side template injection via '{name}'",
                          f"Sending {payload} in '{name}' made the server compute {expect}. The input is evaluated by the "
                          "template engine, which usually leads to remote code execution.",
                          "Never put user input into a template that is then rendered; pass it as data only.",
                          _set_param(url, name, marker + payload), evidence=f"{payload} -> {expect}", confidence="likely")
    return None


def check_crlf(client, url, name):
    token = uuid.uuid4().hex[:8]
    for sep in ("%0d%0a", "%0D%0A", "\r\n", "%0a", "%E5%98%8A%E5%98%8D"):
        payload = f"xlq1{sep}{CRLF_HEADER}: {token}"
        r = client.get(_set_param(url, name, payload))
        if r is None:
            continue
        if r.header(CRLF_HEADER.lower()) == token or any(
                k.lower() == CRLF_HEADER.lower() and v == token for k, v in r.headers.items()):
            return finding("medium", "misconfiguration", f"CRLF / header injection via '{name}'",
                          f"A newline in '{name}' let Xlook add its own HTTP response header. An attacker can inject "
                          "headers, set cookies, or split the response (leading to cache poisoning or XSS).",
                          "Strip or reject carriage-return and newline characters in values used in headers.",
                          _set_param(url, name, payload), evidence=f"injected {CRLF_HEADER}", confidence="likely")
    return None


def check_host_header(client, url):
    evil = f"xlook-{uuid.uuid4().hex[:8]}.example.net"
    r = client.get(url, headers={"Host": evil})
    if r is None or not r.body:
        return None
    if evil in r.body:
        return finding("medium", "misconfiguration", "Host header is reflected (possible host-header injection)",
                      f"The server echoed an attacker-supplied Host header ({evil}) into the page. If password-reset links "
                      "are built from the Host header, an attacker can poison them and steal reset tokens.",
                      "Use a fixed, configured canonical host for links and emails; validate the Host header against an allow-list.",
                      url, evidence=f"Host {evil} reflected", confidence="likely")
    return None

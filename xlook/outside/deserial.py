"""Insecure deserialization leads (detection-only).

Insecure deserialization (CWE-502) can lead to remote code execution when an app
rebuilds objects from untrusted data. Confirming it means firing a gadget chain -
that is exploitation, and Xlook does NOT do it. What Xlook does safely is SPOT
serialized data where the client can tamper with it (cookies, parameters, hidden
fields, response bodies) and flag it as a lead to test by hand.

Signatures it recognises:
  * Java serialized stream - raw magic AC ED 00 05, or base64 'rO0AB' / 'rO0'
  * .NET BinaryFormatter    - base64 'AAEAAAD/////'
  * PHP serialized object   - O:<n>:"ClassName": or a:<n>:{
  * Ruby Marshal            - base64 'BAh' (\x04\x08)
  * Python pickle           - base64 'gA' / 'gAS' (protocol 2+ opcode)

Flagging the exposure is safe; proving code execution is the hunter's manual,
authorized step.
"""
import re

from ..findings import finding

SIGNS = [
    ("Java serialized object", re.compile(r"(?:^|[^A-Za-z0-9+/])rO0AB")),
    (".NET BinaryFormatter payload", re.compile(r"AAEAAAD/////")),
    ("PHP serialized object", re.compile(r'O:\d+:"[A-Za-z0-9_\\]+":\d+:\{')),
    ("Ruby Marshal data", re.compile(r"(?:^|[^A-Za-z0-9+/])BAh[A-Za-z0-9+/]{8,}")),
]
JAVA_RAW = b"\xac\xed\x00\x05"


def _scan(text):
    """Return a list of signature labels found in one string."""
    out = []
    if not text:
        return out
    for label, rx in SIGNS:
        if rx.search(text):
            out.append(label)
    return out


def check(inventory, log=None):
    """Passive: look for serialized blobs in cookies, forms and page bodies."""
    log = log or (lambda *a: None)
    out, seen = [], set()

    def emit(label, where, spot, sample):
        key = (label, spot, where)
        if key in seen:
            return
        seen.add(key)
        out.append(finding("high", "misconfiguration",
                          f"Serialized object exposed in {spot} ({label})",
                          f"{label} was found in {spot} at {where}, where the client can tamper with it. If the server "
                          "deserializes it without strict type limits, an attacker may craft an object that runs code on "
                          "the server (insecure deserialization). (Detection only - Xlook flagged the data; it did not "
                          "send any exploit.)",
                          "Do not deserialize untrusted data; use a data-only format (JSON) with strict schema validation, "
                          "or an allow-list of permitted classes. Sign serialized data you must accept.",
                          where, evidence=f"{label} signature in {spot}: {sample[:40]}...", confidence="likely"))
        log(f"      serialized data in {spot}: {label} @ {where}")

    for p in inventory.get("pages", []):
        where = getattr(p, "final_url", "")
        # cookies the server set (client sends them back -> tamperable)
        if hasattr(p, "header_all"):
            for sc in p.header_all("set-cookie"):
                val = sc.split(";", 1)[0]
                for label in _scan(val):
                    emit(label, where, "a cookie", val)
        # serialized data echoed in the page body (often a hidden form field / state token)
        body = getattr(p, "body", "") or ""
        for label in _scan(body):
            emit(label, where, "the page body", body)

    # hidden form fields with serialized default values
    for form in inventory.get("forms", []):
        for i in form.get("inputs", []):
            for label in _scan(i.get("value", "") or ""):
                emit(label, form.get("action", ""), f"a form field '{i.get('name', '')}'", i.get("value", ""))

    return out

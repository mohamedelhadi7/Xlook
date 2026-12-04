"""XXE (XML External Entity) detection.

If a server parses XML you send and resolves "external entities", you can make it
fetch a URL (blind, confirmed out-of-band) or read a local file (in-band, if the
file content comes back). Xlook only tries endpoints that accept XML.

  with --oob : send an external entity pointing at the OOB listener; a hit
               confirms the parser resolves external entities (high, confirmed).
  always     : send a malformed-entity probe and look for an XML-parser error
               that proves the input reaches an XML parser (medium, candidate).

Detection only: the external entity points at your own listener; Xlook does not
read real files or internal URLs.
"""
import uuid

from ..findings import finding

XML_CT = {"Content-Type": "application/xml"}

ERROR_PROBE = '<?xml version="1.0"?><!DOCTYPE r [<!ENTITY x "test">]><r>&x;&undefined_entity;</r>'
XXE_ERRORS = ("undefined entity", "DOCTYPE is disallowed", "entity", "xmlParseEntityRef", "SAXParseException",
              "org.xml.sax", "lxml.etree", "XMLSyntaxError", "not well-formed", "parser error")


def _oob_payload(canary):
    return (f'<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe SYSTEM "{canary}">]><r>&xxe;</r>')


def check_endpoint(client, url, listener=None):
    """Try one endpoint that might parse XML (found by crawling or a guess)."""
    # out-of-band confirmation
    if listener is not None:
        token = "xx" + uuid.uuid4().hex[:12]
        r = client.get(url, method="POST", body=_oob_payload(listener.url(token)), headers=XML_CT)
        if r is not None and listener.was_hit(token, wait=1.0):
            return finding("high", "misconfiguration", "XXE confirmed (external entity resolved)",
                          f"{url} parsed XML and fetched an external entity from Xlook's listener. An attacker can read "
                          "server files or reach internal systems through the XML parser.",
                          "Disable external entities and DOCTYPE processing in the XML parser (set it to secure defaults).",
                          url, evidence="XML parser called our canary URL", confidence="confirmed")
    # in-band: does it even parse XML (error signature)?
    r = client.get(url, method="POST", body=ERROR_PROBE, headers=XML_CT)
    if r is not None and r.status is not None and r.body:
        low = r.body.lower()
        if any(e.lower() in low for e in XXE_ERRORS):
            return finding("info", "info_leak", "Endpoint accepts XML (test for XXE by hand)",
                          f"{url} parses XML you send (it returned a parser error). Parsing XML is not itself a bug, but it "
                          "is where XXE lives. Confirm with an out-of-band external entity (run with --oob) before reporting.",
                          "If XML input is not needed, reject it; otherwise disable external entities and DOCTYPE.",
                          url, evidence="XML parser error returned", confidence="possible")
    return None


def candidate_endpoints(inventory):
    """URLs worth trying: anything that already spoke XML, plus forms' actions
    and common API paths."""
    urls = set()
    for resp in inventory["pages"]:
        if "xml" in resp.header("content-type"):
            urls.add(resp.final_url)
    for form in inventory.get("forms", []):
        urls.add(form["action"])
    origins = {f"{p.scheme}://{p.netloc}" for p in
               (__import__("urllib.parse", fromlist=["urlparse"]).urlparse(r.final_url) for r in inventory["pages"])}
    for o in origins:
        for path in ("/api", "/api/xml", "/xml", "/soap", "/ws", "/upload", "/import",
                     "/api/import", "/api/users", "/rest"):
            urls.add(o + path)
    return sorted(urls)

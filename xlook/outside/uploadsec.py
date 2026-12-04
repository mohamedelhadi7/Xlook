"""File-upload security checks (detection-only).

The dangerous bug here is *unrestricted upload*: if a site lets you upload a
`.php` (or similar) file and then serves it, an attacker uploads a "webshell" and
runs commands on the server. Xlook checks this **safely**:

  * It finds upload forms (an <input type="file">).
  * With --active it uploads ONE harmless marker file - a plain `.txt` with random
    text, never anything executable - and sees whether the server accepts it.
  * If the response reveals where the file was stored, Xlook fetches that URL to
    check whether uploads are publicly reachable (the precondition for a webshell).

It NEVER uploads a webshell, script or any executable content, and it never tries
to run anything. Proving real code execution is a manual step, done with the
program's explicit permission.
"""
import random
import string
from urllib.parse import urlparse, urljoin

from ..findings import finding

MARKER = "XLOOK-UPLOAD-" + "".join(random.choice(string.ascii_uppercase + string.digits) for _ in range(10))
TEST_NAME = "xlook_upload_test.txt"


def _upload_forms(inventory):
    out = []
    for f in inventory.get("forms", []):
        if any(i.get("type", "").lower() == "file" for i in f.get("inputs", [])):
            out.append(f)
    return out


def _multipart(fields, file_field, filename, content):
    boundary = "----xlookBoundary" + "".join(random.choice(string.digits) for _ in range(12))
    lines = []
    for k, v in fields.items():
        lines += [f"--{boundary}", f'Content-Disposition: form-data; name="{k}"', "", v]
    lines += [f"--{boundary}",
              f'Content-Disposition: form-data; name="{file_field}"; filename="{filename}"',
              "Content-Type: text/plain", "", content,
              f"--{boundary}--", ""]
    return "\r\n".join(lines), f"multipart/form-data; boundary={boundary}"


def check(client, inventory, active=False, log=None):
    log = log or (lambda *a: None)
    out = []
    forms = _upload_forms(inventory)
    for form in forms:
        action = form.get("action", "")
        path = urlparse(action).path or "/"
        out.append(finding("info", "misconfiguration", f"File upload form found ({path})",
                          "An upload form was found. Unrestricted uploads are high-impact (a webshell = full server "
                          "compromise), so confirm the server restricts file type and does not serve uploads as code.",
                          "Allow-list safe extensions, store uploads outside the web root, and never execute them.",
                          action, evidence="form with <input type=file>", confidence="possible"))
        if not active:
            continue

        file_field = next((i["name"] for i in form.get("inputs", [])
                           if i.get("type", "").lower() == "file" and i.get("name")), None)
        if not file_field or not action or not client.scope.allows(action)[0]:
            continue
        others = {i["name"]: "x" for i in form.get("inputs", [])
                  if i.get("name") and i.get("type", "").lower() not in ("file", "submit")}
        body, ctype = _multipart(others, file_field, TEST_NAME, MARKER)
        try:
            r = client.get(action, method="POST", body=body, headers={"Content-Type": ctype})
        except Exception:  # noqa: BLE001
            continue

        if not r.status or r.status >= 400:
            continue                                   # rejected: good
        accepted = finding("medium", "misconfiguration", f"Server accepted an uploaded file ({path})",
                         "The server accepted a file upload from Xlook's harmless test file. If type restrictions are "
                         "missing or only enforced in the browser, an attacker can upload a webshell instead. "
                         "(Detection only - Xlook uploaded a plain .txt, nothing executable.)",
                         "Enforce an extension allow-list on the server and store uploads outside the web root.",
                         action, evidence=f"POST accepted {TEST_NAME} (HTTP {r.status})", confidence="confirmed")
        out.append(accepted)
        log(f"      upload accepted: {path} (HTTP {r.status})")

        # did the response reveal where it landed? if so, is it publicly reachable?
        stored = _find_stored_url(r.body or "", action)
        if stored and client.scope.allows(stored)[0]:
            try:
                g = client.get(stored)
            except Exception:  # noqa: BLE001
                g = None
            if g and g.status == 200 and MARKER in (g.body or ""):
                out.append(finding("high", "misconfiguration", f"Uploaded file is publicly reachable ({path})",
                                 f"The uploaded test file was served back from {stored}. Reachable uploads are exactly the "
                                 "precondition for a webshell: upload code, then open its URL to run it. (Detection only - "
                                 "Xlook confirmed its harmless .txt was reachable, nothing more.)",
                                 "Store uploads outside the web root or behind a handler that never executes them.",
                                 stored, evidence="uploaded marker file was served back", confidence="confirmed"))
                log(f"      uploaded file reachable at {stored}")
    return out


def _find_stored_url(body, action):
    """Pull a path/URL to the stored file out of the response, if it names our test file."""
    import re
    m = re.search(r'([^\s"\'<>]*xlook_upload_test\.txt)', body)
    if not m:
        return None
    ref = m.group(1)
    return urljoin(action, ref)

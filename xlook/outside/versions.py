"""API version testing (detection-only).

When an app ships /api/v2, the old /api/v1 is often left running - and older
versions are frequently less protected (missing checks that were added later).
Xlook spots a version marker in the URLs it already found (/v2/, /api/v3/...) and
checks whether LOWER versions still respond. Detection only: it just GETs the
older path and flags a real response as a lead to test by hand.
"""
import re
from urllib.parse import urlsplit, urlunsplit

from ..findings import finding

VER = re.compile(r"/v(\d+)(?:/|$)")


def check(client, inventory, log=None):
    log = log or (lambda *a: None)
    out, seen = [], set()
    for p in inventory.get("pages", []):
        url = getattr(p, "final_url", "")
        s = urlsplit(url)
        m = VER.search(s.path)
        if not m:
            continue
        cur = int(m.group(1))
        if cur == 0:
            continue
        tag = f"/v{cur}"
        idx = s.path.find(tag)
        for older in range(cur - 1, max(cur - 4, -1), -1):          # test up to 3 older versions
            old_path = s.path[:idx] + f"/v{older}" + s.path[idx + len(tag):]
            old_url = urlunsplit((s.scheme, s.netloc, old_path, s.query, ""))
            if (s.netloc, old_path) in seen or not client.scope.allows(old_url)[0]:
                continue
            seen.add((s.netloc, old_path))
            try:
                r = client.get(old_url)
            except Exception:  # noqa: BLE001
                continue
            if r is not None and r.status == 200 and r.body and len(r.body) > 30:
                out.append(finding("medium", "misconfiguration",
                                  f"Older API version still reachable (/v{older})",
                                  f"The app uses /v{cur}, but the older /v{older} endpoint ({old_path}) still answers. Old "
                                  "versions often miss security fixes added later, so an attacker may reach a weaker copy of "
                                  "the same functionality. (Detection only.)",
                                  f"Retire old API versions, or apply the same authentication and checks to them as to /v{cur}.",
                                  old_url, evidence=f"/v{older} returned HTTP 200 with content", confidence="confirmed"))
                log(f"      older API version reachable: {old_path}")
    return out

"""OpenAPI / Swagger discovery and route inventory.

Many apps publish a machine-readable description of their whole API (an OpenAPI
or Swagger document). If it is reachable, it hands you every endpoint, method and
parameter - a huge head start. Xlook looks for the usual locations, parses the
document, and turns the routes into real endpoints the active checks then test.
"""
import json
import re
from urllib.parse import urljoin, urlparse

COMMON_PATHS = [
    "/openapi.json", "/swagger.json", "/swagger/v1/swagger.json", "/v1/openapi.json", "/v2/api-docs",
    "/v3/api-docs", "/api-docs", "/api/swagger.json", "/api/openapi.json", "/swagger/doc.json",
    "/openapi.yaml", "/swagger.yaml", "/api.json", "/docs/openapi.json", "/.well-known/openapi.json",
]
METHODS = {"get", "post", "put", "patch", "delete", "head", "options"}


def discover(client, origins, log=None):
    """Return (specs, findings). specs: list of parsed route dicts."""
    log = log or (lambda *a: None)
    from ..findings import finding
    specs, findings, seen = [], [], set()
    for origin in origins:
        for path in COMMON_PATHS:
            url = urljoin(origin, path)
            if not client.scope.allows(url)[0]:
                continue
            r = client.get(url)
            if not r or r.status != 200 or not r.body:
                continue
            doc = _parse(r.body)
            if not doc or "paths" not in doc:
                continue
            routes = _routes(doc, origin)
            if not routes or url in seen:
                continue
            seen.add(url)
            specs.extend(routes)
            log(f"      API spec at {url}: {len(routes)} route(s)")
            findings.append(finding("medium", "info_leak", f"API documentation exposed ({path})",
                                   f"{url} publishes the full API description: {len(routes)} endpoints with their methods "
                                   "and parameters. Useful to you - and to attackers mapping the API.",
                                   "If the API docs are not meant to be public, restrict them to authenticated staff.",
                                   url, evidence=f"{len(routes)} routes", confidence="confirmed"))
    return specs, findings


def _parse(text):
    text = text.strip()
    try:
        return json.loads(text)
    except ValueError:
        pass
    return _tiny_yaml(text)        # minimal YAML for simple swagger.yaml files


def _routes(doc, origin):
    base = ""
    if isinstance(doc.get("servers"), list) and doc["servers"]:
        base = doc["servers"][0].get("url", "")
    elif doc.get("basePath"):
        base = doc["basePath"]
    base = base.rstrip("/")
    out = []
    for path, item in (doc.get("paths") or {}).items():
        if not isinstance(item, dict):
            continue
        for method, op in item.items():
            if method.lower() not in METHODS:
                continue
            params = []
            if isinstance(op, dict):
                for p in op.get("parameters", []) or []:
                    if isinstance(p, dict) and p.get("name"):
                        params.append(p["name"])
            full = urljoin(origin, base + path) if not path.startswith("http") else path
            out.append({"url": full, "method": method.upper(), "params": params, "path": base + path})
    return out


def _tiny_yaml(text):
    """Very small YAML reader: enough to pull 'paths:' and the method lines from a
    simple swagger.yaml. Not a full parser; returns {} if it cannot."""
    if "paths:" not in text:
        return {}
    paths, cur = {}, None
    for raw in text.splitlines():
        if re.match(r"^\s{0,2}paths:", raw):
            cur = "paths"
            continue
        if cur != "paths":
            continue
        m = re.match(r"^\s{2,4}(/\S*):\s*$", raw)
        if m:
            cur_path = m.group(1)
            paths[cur_path] = {}
            continue
        m = re.match(r"^\s{4,8}(get|post|put|patch|delete|head|options):\s*$", raw, re.I)
        if m and paths:
            last = list(paths)[-1]
            paths[last][m.group(1).lower()] = {}
    return {"paths": paths} if paths else {}


def to_inventory(specs):
    """Fold discovered API routes into the crawler's inventory shape so the active
    checks pick them up (GET routes become param targets; all become endpoints)."""
    params, forms = {}, []
    for r in specs:
        key = r["url"].split("?")[0]
        if r["params"]:
            params.setdefault(key, set()).update(r["params"])
        if r["method"] in ("POST", "PUT", "PATCH") and r["params"]:
            forms.append({"action": key, "method": "post", "inputs": [{"name": n, "type": "text"} for n in r["params"]]})
    return {"params": {k: sorted(v) for k, v in params.items()}, "forms": forms}

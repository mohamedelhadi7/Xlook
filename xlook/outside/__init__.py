"""Outside mode: review a running website from the attacker's side.

Pipeline (phased, like a real assessment):
    scope  -> only in-scope hosts, enforced on every request
    crawl  -> discover pages, forms, parameters, scripts
    passive-> headers, cookies, TLS, CORS, versions, secrets in pages/JS  (always safe)
    probe  -> exposed files and admin/database panels                     (safe GETs)
    active -> reflected input, SQL errors, open redirects    (only with active=True)
    report -> findings + a "how to verify by hand" checklist per finding

Xlook detects and documents. It never exploits, extracts data, or logs in.
"""
import time
from urllib.parse import urlparse

from ..findings import sort_key
from . import access, active, advanced, apispec, authmap, crawler, discovery, fingerprint, passive, probe, sources, templates_engine
from . import oob as oob_mod
from .http_client import Client
from .scope import Scope, ScopeError

# For each finding category: how the hunter confirms it by hand before reporting.
VERIFY = {
    "sql_error": "Open the URL in a browser, add a single quote to the parameter and confirm the database error. Then try "
                 "'<param> AND 1=1' vs 'AND 1=2' and watch the page change. Do NOT extract data unless the program's scope "
                 "explicitly allows it; a screenshot of the error is usually enough proof.",
    "reflected_input": "Open the URL and replace the marker with a harmless proof such as <b>xlq</b>; confirm it renders as "
                       "bold (HTML is not escaped). Only escalate to a non-destructive alert() proof if the program allows it.",
    "open_redirect": "Open the URL in a browser and confirm it sends you to the external site. Screenshot the address bar "
                     "before and after.",
    "exposed_file": "Open the file in a browser and confirm it really contains secrets/source (not an error page). Note the "
                    "exact bytes as proof; do not use the secrets.",
    "exposed_panel": "Confirm the panel loads for an unauthenticated visitor. Do NOT attempt to log in or guess passwords.",
    "secret": "Confirm the key is real and still valid only through the program's allowed method (many programs accept the "
              "fact it is published). Never use the key against production.",
    "missing_header": "Confirm with the browser dev-tools Network tab that the header is absent on the response.",
    "cookie": "In dev-tools, open Application -> Cookies and confirm the missing flags on the session cookie.",
    "directory_listing": "Open the folder URL and confirm the file list is shown.",
    "cors": "Confirm with: curl -H 'Origin: https://evil.example' -I <url> and check the Access-Control-Allow-Origin line.",
    "tls": "Confirm in the browser (the padlock warning) or with: openssl s_client -connect host:443.",
    "version_disclosure": "Confirm the header in dev-tools; usually informational only.",
    "info_leak": "Open the URL and confirm what is disclosed.",
}


def scan_site(seeds, scope, rate=10.0, max_pages=200, max_depth=3, do_active=False, max_requests=3000,
              workers=8, templates_dir=None, do_discover=True, wordlist=None, sqli_time=False, sqli_headers=False,
              takeover_hosts=None, use_oob=False, max_points=400, keep_per_template=3, use_wayback=False,
              audit=None, cookie_a=None, cookie_b=None, roles=None, use_browser=False, log=None):
    log = log or (lambda *a: None)
    start = time.time()
    if audit:
        audit.record("scan_start", scope=scope.hosts(), seeds=list(seeds), active=do_active)
    client = Client(scope, rate=rate, max_requests=max_requests, workers=workers, verbose=log, audit=audit)
    # every seed must be in scope before we start
    for s in seeds:
        ok, reason = scope.allows(s)
        if not ok:
            raise ScopeError(f"seed {s} is not in scope: {reason}")

    log("[1/5] Gathering sources (robots.txt, sitemap" + (", web archive" if use_wayback else "") + ") and crawling...")
    seed_origins = sorted({f"{urlparse(s).scheme}://{urlparse(s).netloc}/" for s in seeds})
    extra_seeds = sources.gather(client, seed_origins, scope, use_wayback=use_wayback, log=log)
    all_seeds = list(dict.fromkeys(list(seeds) + extra_seeds))
    if extra_seeds:
        log(f"      added {len(extra_seeds)} seed URL(s) from robots/sitemap/archive")
    inv = crawler.crawl(client, all_seeds, max_pages=max_pages, max_depth=max_depth, keep_per_template=keep_per_template, log=log)
    origins = sorted({f"{urlparse(r.final_url).scheme}://{urlparse(r.final_url).netloc}/" for r in inv["pages"]})
    # OpenAPI/Swagger discovery -> fold its routes in as testable endpoints
    specs, spec_findings = apispec.discover(client, origins, log=log)
    if specs:
        extra = apispec.to_inventory(specs)
        for k, v in extra["params"].items():
            inv["params"].setdefault(k, [])
            inv["params"][k] = sorted(set(inv["params"][k]) | set(v))
        inv["forms"] += extra["forms"]
        log(f"      API spec added {len(specs)} route(s) to test")
    log(f"      {len(inv['pages'])} page(s), {len(inv['forms'])} form(s), "
        f"{sum(len(v) for v in inv['params'].values())} parameter(s), {len(inv['scripts'])} script(s)")

    findings = list(spec_findings)
    findings += fingerprint.finding_for(fingerprint.identify(inv["pages"]))
    log("[2/5] Passive checks (headers, cookies, secrets, TLS)...")
    for resp in inv["pages"]:
        findings += passive.check_response(resp)
    for r in client.get_many(inv["scripts"]):
        if r.status == 200:
            findings += passive.check_response(r, is_js=True)
    findings += passive.check_tls(client)
    origins = sorted({f"{urlparse(r.final_url).scheme}://{urlparse(r.final_url).netloc}/" for r in inv["pages"]})
    findings += advanced.check_cors(client, inv["pages"])
    findings += advanced.check_graphql(client, origins)
    if takeover_hosts:
        findings += advanced.check_takeover(client, takeover_hosts, log=log)

    log("[3/5] Probing exposed files and panels + running templates...")
    findings += probe.run(client, inv, log=log)
    tfindings, tused = templates_engine.run(client, inv, extra_dir=templates_dir, log=log)
    findings += tfindings
    log(f"      ran {tused} template check(s)")

    discovered = []
    if do_discover:
        log("[4/5] Content discovery (unlinked paths from the wordlist)...")
        dfindings, discovered = discovery.run(client, inv, wordlist=wordlist, log=log)
        findings += dfindings
        log(f"      checked wordlist, found {len(discovered)} path(s)")
    else:
        log("[4/5] Content discovery skipped (--no-discover).")

    findings += access.check_unauth_access(client, inv)
    findings += access.idor_candidates(inv)
    findings += access.business_logic_leads(inv)
    findings += authmap.map_auth(inv)
    if cookie_a and cookie_b:
        log("      two-account access-control test (cookie A vs cookie B)...")
        findings += authmap.idor_two_account(client, inv, cookie_a, cookie_b, log=log)
    if roles:
        log(f"      authorization role matrix ({len(roles)} role(s) vs anonymous)...")
        findings += authmap.role_matrix(client, inv, roles, candidates=discovered, log=log)
    from . import authsec, sessionsec, uploadsec, deserial
    log("      login / authentication security checks...")
    findings += authsec.check(client, inv, active=do_active, log=log)
    log("      session cookie / token security checks...")
    findings += sessionsec.check(client, inv, log=log)
    log("      file-upload security checks...")
    findings += uploadsec.check(client, inv, active=do_active, log=log)
    log("      insecure-deserialization leads...")
    findings += deserial.check(inv, log=log)
    from . import methods, versions
    log("      HTTP method & parameter-pollution checks...")
    findings += methods.check_methods(client, inv, log=log)
    findings += methods.check_hpp(client, inv, log=log)
    log("      API version checks...")
    findings += versions.check(client, inv, log=log)
    from . import disclosure
    log("      finding the authorized disclosure channel...")
    channel, chan_findings = disclosure.find_channel(client, inv, log=log)
    findings += chan_findings
    result_channel = channel

    for resp in inv["pages"]:     # free page bodies now that passive checks are done (big-site memory)
        resp.body = ""

    if do_active:
        log("[5/5] Safe active detection (SQLi, SSRF, XXE, traversal, SSTI, redirects)...")
        from . import validate as _validate
        prof = None
        if inv["pages"]:
            prof = _validate.profile_host(client, inv["pages"][0].final_url, log=log)
        if use_oob:
            with oob_mod.Listener(host_ip="127.0.0.1" if _is_local(inv) else None) as listener:
                log(f"      OOB listener on {listener.domain} (for SSRF/XXE confirmation)")
                findings += active.run(client, inv, do_time=sqli_time, do_headers=sqli_headers, listener=listener,
                                       max_points=max_points, profile=prof, log=log)
        else:
            findings += active.run(client, inv, do_time=sqli_time, do_headers=sqli_headers, max_points=max_points,
                                   profile=prof, log=log)
        # discount exposure findings on hosts that answer 200 for everything
        if prof:
            findings = [_validate.discount_exposure(f, prof) for f in findings]
    else:
        log("[5/5] Active detection skipped (add --active to enable, in scope only).")

    if use_browser:
        from . import browser
        if browser.available():
            log("[+] Browser engine: rendering pages in headless Chromium (DOM XSS, client-side)...")
            findings += browser.run(scope, [p.final_url for p in inv["pages"]] or list(seeds),
                                    rate=rate or 5.0, log=log)
        else:
            log("[+] Browser engine requested but Playwright/Chromium is not installed - skipping.")
            log("      " + browser.install_hint().replace("\n", "\n      "))

    findings = _dedupe(findings)
    for f in findings:
        f["verify"] = VERIFY.get(f["category"], "Confirm the finding manually before reporting.")
    findings.sort(key=sort_key)
    if audit:
        for f in findings:
            audit.record("finding", severity=f["severity"], category=f["category"], title=f["title"], where=f.get("where"))
        audit.record("scan_end", findings=len(findings), requests=client.count, blocked=client.blocked)
    return {"meta": {"mode": "outside", "target": ", ".join(scope.hosts()), "seeds": seeds,
                     "pages": len(inv["pages"]), "forms": len(inv["forms"]),
                     "params": sum(len(v) for v in inv["params"].values()), "scripts": len(inv["scripts"]),
                     "discovered": len(discovered), "templates": inv.get("templates", 0), "endpoint_shapes": inv.get("templates", 0),
                     "template_checks": tused, "requests": client.count, "blocked": client.blocked,
                     "block_note": client.block_note, "active": do_active,
                     "seconds": round(time.time() - start, 1),
                     "details": f"{len(inv['pages'])} pages, {client.count} requests, "
                                f"{'active+passive' if do_active else 'passive only'}"},
            "findings": findings, "inventory": inv, "channel": result_channel}


def _is_local(inv):
    from urllib.parse import urlparse
    return any(urlparse(p.final_url).hostname in ("127.0.0.1", "localhost") for p in inv["pages"])


def _dedupe(findings):
    """One finding per (category, where). Missing-header findings repeat across
    pages; keep them once per host instead of once per page."""
    seen, out = set(), []
    for f in sorted(findings, key=sort_key):
        host = urlparse(f["where"]).netloc
        if f["category"] in ("missing_header", "cookie", "cors", "version_disclosure", "tls"):
            key = (f["category"], f["title"], host)          # once per host
        elif f["category"] == "secret":
            key = (f["category"], f["where"], f["title"], f["evidence"])   # keep each distinct secret
        elif f["category"] in ("exposed_file", "exposed_panel", "info_leak"):
            key = (f["category"], f["where"])                # once per URL (probe + template overlap)
        else:
            key = (f["category"], f["title"], f["where"])
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out

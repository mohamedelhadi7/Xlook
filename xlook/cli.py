"""Command line.

    python -m xlook inside PATH [--history]           review a project's source code
    python -m xlook inside --demo                      review the built-in practice shop
    python -m xlook outside URL --scope FILE [--active]  review a running website
    python -m xlook outside --demo                     review the built-in practice website
"""
import argparse
import os
import sys
import tempfile

from . import __version__, report
from .findings import SEVERITIES, score

C = {"critical": "\033[95m", "high": "\033[91m", "medium": "\033[93m", "low": "\033[33m", "info": "\033[96m",
     "dim": "\033[90m", "bold": "\033[1m", "end": "\033[0m"}


def paint(text, color):
    return f"{C[color]}{text}{C['end']}" if sys.stdout.isatty() else str(text)


def build_parser():
    p = argparse.ArgumentParser(prog="xlook", description="Xlook - a second look at your web application's "
                                "security, from the inside (source code) or the outside (running site).")
    p.add_argument("--version", action="version", version=f"xlook {__version__}")
    sub = p.add_subparsers(dest="mode", required=True)
    i = sub.add_parser("inside", help="review source code: SQL injection, command injection, secrets, database passwords...")
    i.add_argument("path", nargs="?", help="project folder (or a single file)")
    i.add_argument("--history", action="store_true", help="also search the whole git history for secrets")
    i.add_argument("--strict", action="store_true", help="do not lower the severity of findings in tests/, samples/, examples/...")
    i.add_argument("--demo", action="store_true", help="review the built-in practice shop (with a git history)")
    i.add_argument("-o", "--output", default="xlook_report", help="output folder (default ./xlook_report)")
    o = sub.add_parser("outside", help="review a running website: headers, exposed files, panels, secrets, reflected input...")
    o.add_argument("url", nargs="*", help="seed URL(s) to start from")
    o.add_argument("--scope", help="scope file listing the hosts you are allowed to test (one rule per line)")
    o.add_argument("--subdomains", action="store_true", help="with a single URL, also allow its sub-domains")
    o.add_argument("--active", action="store_true", help="also run safe active detection (SQL injection, reflected input, "
                   "open redirects). Detection only - never extracts data. In-scope targets only.")
    o.add_argument("--sqli-time", action="store_true", help="include time-based blind SQLi detection (slower: sends short "
                   "database sleeps). Needs --active.")
    o.add_argument("--sqli-headers", action="store_true", help="also test HTTP headers (User-Agent, Referer, X-Forwarded-For) "
                   "for SQL injection. Needs --active.")
    o.add_argument("--oob", action="store_true", help="run a local out-of-band listener to CONFIRM blind SSRF and XXE "
                   "(works when the target can reach your machine). Needs --active.")
    o.add_argument("--rate", type=float, default=10.0, help="max requests per second, shared across workers (default 10; lower = politer)")
    o.add_argument("--workers", type=int, default=8, help="how many requests in flight at once (default 8)")
    o.add_argument("--templates", help="folder of your own JSON check templates (added to the built-in ones)")
    o.add_argument("--no-discover", action="store_true", help="skip wordlist content discovery")
    o.add_argument("--wordlist", help="your own content-discovery wordlist (replaces the built-in one)")
    o.add_argument("--recon", action="store_true", help="first enumerate sub-domains (certificate-transparency logs) "
                   "and scan the in-scope, live ones too")
    o.add_argument("--max-pages", type=int, default=300, help="most pages to crawl (default 300)")
    o.add_argument("--max-points", type=int, default=400, help="most distinct (endpoint-shape, parameter) pairs to actively test (default 400)")
    o.add_argument("--keep-per-template", type=int, default=3, help="examples to keep per repeated URL shape, e.g. /product/{num} (default 3)")
    o.add_argument("--wayback", action="store_true", help="also pull historical URLs from the web archive (Wayback Machine)")
    o.add_argument("--save", metavar="DIR", help="save the scan (project.json) and an audit trail (audit.log) to this folder")
    o.add_argument("--cookie-a", help="session cookie for account A (for the two-account IDOR / access-control test)")
    o.add_argument("--cookie-b", help="session cookie for account B (used with --cookie-a)")
    o.add_argument("--researcher", metavar="FILE",
                   help="path to a researcher.json (name, title, email, links) used in the disclosure-email draft")
    o.add_argument("--browser", action="store_true",
                   help="also run the optional browser engine (headless Chromium via Playwright) for DOM-based XSS "
                        "and JS-rendered pages. Needs: pip install playwright && python -m playwright install chromium")
    o.add_argument("--role", action="append", metavar="NAME=COOKIE", default=[],
                   help="a login identity for the authorization role matrix, e.g. --role user=SESSIONID=abc "
                        "--role admin=SESSIONID=xyz (repeatable; name it 'admin'/'root' for the privileged one). "
                        "Anonymous is always tested too.")
    o.add_argument("--max-requests", type=int, default=5000, help="hard cap on total requests (default 5000)")
    o.add_argument("--demo", action="store_true", help="scan the built-in local practice website (safe, legal target)")
    o.add_argument("-o", "--output", default="xlook_report", help="output folder (default ./xlook_report)")
    return p


def print_findings(findings):
    for f in findings:
        where = f["where"] + (f":{f['line']}" if f.get("line") else "")
        print("   " + paint(f"{f['severity'].upper():<8}", f["severity"]) + f" {f['title']}  " + paint(where, "dim"))


def run_inside(args):
    from .inside import scan_project
    if args.demo:
        from .lab import shop_source
        target = shop_source.build(tempfile.mkdtemp(prefix="xlook_shop_"), with_git_history=True)
        args.history = True
        print(paint("Practice shop created in " + target, "dim"))
    elif args.path:
        target = args.path
        if not os.path.exists(target):
            print(f"error: {target} does not exist")
            return 2
    else:
        print("error: give a project folder, or use --demo")
        return 2
    print(paint(f"Xlook {__version__} - inside mode", "bold") + f" - {os.path.abspath(target)}")
    result = scan_project(target, history=args.history, strict=args.strict)
    meta = result["meta"]
    langs = ", ".join(f"{n} {k}" for k, n in sorted(meta["languages"].items())) or "no code files"
    print(f"      {meta['files']} files ({langs})" + (f", git history: {meta['history_note'] or 'scanned'}" if args.history else ""))
    print()
    print_findings(result["findings"])
    s, g = score(result["findings"])
    c = {k: sum(1 for f in result["findings"] if f["severity"] == k) for k in SEVERITIES}
    os.makedirs(args.output, exist_ok=True)
    html, js = os.path.join(args.output, "report.html"), os.path.join(args.output, "report.json")
    report.write_html(html, result)
    report.write_json(js, result)
    print("\nSummary: " + ", ".join(f"{c[k]} {k}" for k in SEVERITIES) + f"  - grade {g}  ({meta['seconds']} s)")
    print(f"Reports: {html}\n         {js}")
    return 1 if result["findings"] else 0


def run_outside(args):
    from .outside import scan_site
    from .outside.scope import Scope, ScopeError, PRIVATE_NOTE
    demo_srv = None
    if args.demo:
        from .lab import vuln_site
        demo_srv, base = vuln_site.serve()
        seeds, scope = [base], Scope.single(base)
        args.active = True
        args.sqli_time = True
        args.sqli_headers = True
        args.oob = True
        args.rate = 0        # local practice site: no rate limit needed
        args.workers = 16
        print(paint("Local practice site started at " + base, "dim"))
    else:
        if not args.url:
            print("error: give a seed URL (and --scope FILE), or use --demo")
            return 2
        seeds = [u if "//" in u else "https://" + u for u in args.url]
        if args.scope:
            if not os.path.exists(args.scope):
                print(f"error: scope file {args.scope} not found")
                return 2
            scope = Scope.from_file(args.scope)
        else:
            scope = Scope.single(seeds[0], include_subdomains=args.subdomains)
            print(paint(f"No --scope file given: limiting to {', '.join(scope.hosts())} only. "
                        "For a bug-bounty program, pass its scope with --scope.", "dim"))
    takeover_hosts = None
    if getattr(args, "recon", False) and not args.demo:
        from .outside import recon
        print(paint("[recon] Enumerating sub-domains via certificate-transparency logs...", "bold"))
        extra, takeover_hosts = [], []
        for host in scope.hosts():
            for h, _ in recon.discover_subdomains(host, scope, check_dns=True,
                                                  log=lambda m="": print(paint(m, "dim"))):
                extra.append(f"https://{h}/")
                takeover_hosts.append(h)
        new = [u for u in extra if u not in seeds]
        print(paint(f"      added {len(new)} in-scope sub-domain(s) to scan", "dim"))
        seeds = list(dict.fromkeys(seeds + extra))
    audit = None
    if getattr(args, "save", None):
        from .outside import storage
        os.makedirs(args.save, exist_ok=True)
        audit = storage.Audit(os.path.join(args.save, "audit.log"))
    print(paint(f"Xlook {__version__} - outside mode", "bold") + f" - scope: {', '.join(scope.hosts())}")
    print(paint(f"      Xlook {PRIVATE_NOTE}. It detects and documents; it never attacks, logs in, or extracts data.", "dim"))
    if args.active and not args.demo:
        print(paint("      --active is ON: sends safe test values to parameters (detection only). "
                    "Only use this on targets you are authorised to test.", "dim"))
    roles = []
    for spec in getattr(args, "role", []) or []:
        if "=" not in spec:
            print(paint(f"      ignoring --role '{spec}' (use NAME=COOKIE)", "dim"))
            continue
        name, cookie = spec.split("=", 1)        # cookie keeps its own '=' (SESSIONID=abc)
        roles.append((name.strip(), cookie.strip()))
    try:
        result = scan_site(seeds, scope, rate=args.rate, max_pages=args.max_pages, do_active=args.active,
                           max_requests=args.max_requests, workers=getattr(args, "workers", 8),
                           templates_dir=args.templates, do_discover=not args.no_discover, wordlist=args.wordlist,
                           sqli_time=getattr(args, "sqli_time", False), sqli_headers=getattr(args, "sqli_headers", False),
                           takeover_hosts=takeover_hosts, use_oob=getattr(args, "oob", False),
                           max_points=args.max_points, keep_per_template=args.keep_per_template,
                           use_wayback=getattr(args, "wayback", False), audit=audit,
                           cookie_a=getattr(args, "cookie_a", None), cookie_b=getattr(args, "cookie_b", None),
                           roles=roles, use_browser=getattr(args, "browser", False),
                           log=lambda m="": print(paint(m, "dim") if m.startswith("  ") else paint(m, "bold")))
    except ScopeError as err:
        print(paint(f"\nrefused: {err}", "high"))
        return 2
    finally:
        if demo_srv:
            demo_srv.shutdown()
    print()
    print_findings(result["findings"])
    s, g = score(result["findings"])
    c = {k: sum(1 for f in result["findings"] if f["severity"] == k) for k in SEVERITIES}
    os.makedirs(args.output, exist_ok=True)
    result["meta"]["scope"] = scope.hosts()               # for the report header
    result["meta"]["tool_version"] = __version__
    paths = {n: os.path.join(args.output, f) for n, f in
             (("html", "report.html"), ("json", "report.json"),
              ("md", "report.md"), ("drafts", "report_drafts.txt"))}
    report.write_html(paths["html"], result)
    report.write_json(paths["json"], result)
    report.write_markdown(paths["md"], result)
    report.write_drafts(paths["drafts"], result)
    finding_files = report.write_finding_files(os.path.join(args.output, "findings"), result)
    from .outside import email_draft
    profile = email_draft.load_profile(getattr(args, "researcher", None))
    email_path = os.path.join(args.output, "disclosure_email.txt")
    email_draft.write_draft(email_path, result, profile, result.get("channel"))
    if profile["name"] == "<YOUR NAME>" and not getattr(args, "researcher", None):
        email_draft.write_profile_template(os.path.join(args.output, "researcher.json"))
    m = result["meta"]
    print(f"\n      crawled {m['pages']} pages ({m.get('endpoint_shapes', 0)} unique endpoint shapes), {m['requests']} requests, "
          f"{'active+passive' if m['active'] else 'passive only'}")
    if m.get("block_note"):
        print(paint("      note: " + m["block_note"], "medium"))
    print("Summary: " + ", ".join(f"{c[k]} {k}" for k in SEVERITIES) + f"  - grade {g}  ({m['seconds']} s)")
    print(f"Reports: {paths['html']} (open in a browser)\n"
          f"         {paths['md']} (full report, paste-ready Markdown)\n"
          f"         {os.path.join(args.output, 'findings')}/ ({len(finding_files)} per-finding files to submit one at a time)\n"
          f"         {paths['json']}\n         {paths['drafts']} (older plain-text drafts)\n"
          f"         {email_path} (coordinated-disclosure email DRAFT - you review and send it yourself)")
    ch = result.get("channel") or {}
    if ch.get("advice"):
        print(paint("Reporting: " + ch["advice"], "bold"))
    if getattr(args, "save", None):
        from .outside import storage
        proj = storage.save_project(args.save, result, scope_rules=scope.hosts())
        if audit:
            audit.record("reports_written", html=paths["html"]); audit.close()
        print(f"Saved:   {proj}\n         {os.path.join(args.save, 'audit.log')} (audit trail)")
    return 1 if any(f["severity"] != "info" for f in result["findings"]) else 0


def main(argv=None):
    os.system("")  # ANSI colours in the Windows terminal
    args = build_parser().parse_args(argv)
    if args.mode == "inside":
        return run_inside(args)
    return run_outside(args)

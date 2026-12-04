# Xlook

[![tests](https://github.com/mohamedelhadi7/Xlook/actions/workflows/tests.yml/badge.svg)](https://github.com/mohamedelhadi7/Xlook/actions/workflows/tests.yml)

**A second look at a web application's security**, from the inside (its source code) or the outside (the running
website). Pure Python 3.8+, no dependencies, Windows / Linux / macOS. Sister project of
[NetScan](https://github.com/mohamedelhadi7/NetScan) (networks); Xlook is for websites and the databases behind them.

It merges and extends two earlier tools: [sqli-guard](https://github.com/mohamedelhadi7/sqli-guard) (SQL-injection
checker) and [secret-sentry](https://github.com/mohamedelhadi7/secret-sentry) (secret scanner).

> Review only code and sites you own or are authorised to test.

## Quick start

```
# inside mode - review source code
python -m xlook inside --demo                 # review the built-in practice shop
python -m xlook inside path/to/project        # review your own project
python -m xlook inside path/to/project --history   # + secrets anywhere in git history

# outside mode - review a running website
python -m xlook outside --demo                 # review the built-in practice website (safe)
python -m xlook outside https://yoursite.com   # one site you own
python -m xlook outside https://app.example.com --scope scope.txt --active   # a bug-bounty target
python -m xlook outside https://example.com --scope scope.txt --recon --active   # + sub-domain recon
python -m xlook outside https://example.com --scope scope.txt --active --oob --save run1/   # OOB-confirm + save project
```

Useful flags: `--recon` (enumerate sub-domains), `--wayback` (pull historical URLs), `--active` (safe injection
detection), `--oob` (confirm SSRF/XXE out-of-band), `--rate N` (requests/second, default 10), `--workers N`
(parallel requests, default 8), `--templates DIR` (your own checks), `--wordlist FILE` (your own content-discovery
list), `--no-discover`, `--save DIR` (write `project.json` + `audit.log`), `--cookie-a`/`--cookie-b`
(two-account IDOR testing), `--role NAME=COOKIE` (authorization role matrix), `--browser` (optional headless-Chromium
DOM-XSS engine).

Open `xlook_report/report.html` in a browser.

## Inside mode: what it finds

| Area | Languages / files | Examples |
|---|---|---|
| SQL injection | Python (AST analysis), PHP, JavaScript/TypeScript, Java | `"SELECT ... " . $_GET['id']`, `` db.query(`... ${req.query.x}`) ``, `executeQuery("..." + name)` |
| Command / code injection | Python, PHP, Node.js | `system($_POST['host'])`, `exec('convert ' + req.query.file)`, `eval()` on input |
| File inclusion, path traversal | PHP, Python | `include($_GET['page'])`, `open(user_path)` |
| Cross-site scripting | PHP, Express, browser JS | `echo $_GET['q']`, `res.send(req.query.name)`, `innerHTML = value` |
| Template injection, deserialization | Python | `render_template_string("..." + name)`, `pickle.loads(data)` |
| Secrets | any text file + git history | AWS / Stripe / GitHub / Slack / Google keys, private keys, JWTs, high-entropy values |
| Database exposure | config files | database URLs with passwords, `DB_PASSWORD=...`, empty DB passwords, committed `.env`, `.sql` dumps, `.db` files |
| Misconfiguration | Python, PHP, any | `debug=True`, `DEBUG = True`, `display_errors = On`, hard-coded `SECRET_KEY`, CORS `*`, TLS verification off |

Every finding has a severity, the file and line, a masked snippet, its CWE (type of weakness) with a link,
a plain explanation and a fix. Code in `tests/`, `samples/`, `examples/`... is still listed but with lower severity
and does not count toward the grade (`--strict` turns this off).

## Outside mode: what it finds

Reviews a **running** website the way an attacker sees it, then hands you leads to confirm by hand.

| Phase | Tool it is like | What it does |
|---|---|---|
| Sub-domain recon (`--recon`) | subfinder | finds sub-domains from certificate-transparency logs, keeps in-scope live ones |
| Source gathering | gau / gospider | pulls crawl seeds from `robots.txt`, `sitemap.xml` and (with `--wayback`) the Wayback Machine's historical URLs — in-scope only |
| API-spec discovery | — | finds exposed OpenAPI / Swagger specs and folds their documented routes and parameters into the test surface |
| Tech fingerprint | Wappalyzer | identifies the stack (WordPress, Django, Laravel, Express, Next.js, React…) from headers and page markers |
| Crawl | — | discovers linked pages, forms, parameters, scripts (concurrent) |
| Passive | — | security headers, cookies, TLS, CORS, version leaks, secrets in JS/pages |
| Auth mapping | — | documents the login / register / reset / logout / MFA surface and session cookies |
| Templates | nuclei | runs JSON check templates (built-in + your own `--templates`) |
| Content discovery | ffuf / dirsearch | finds **unlinked** paths from a wordlist (`.git`, `.env`, `/admin`, backups...) |
| Active (`--active`) | Burp active scan | **SQL injection** (error, boolean-blind, time-blind), **path traversal / LFI**, **template injection (SSTI)**, reflected XSS, open redirect, CRLF & host-header injection — detection only |

### Vulnerability classes

**Injection & active (`--active`, detection-only):** SQL injection (error / boolean-blind / time-blind, across URL
parameters, POST fields and headers) · NoSQL injection · path traversal / local file read (`../../etc/passwd`
signature) · server-side template injection (`{{7*7}}`→`49`) · reflected XSS · open redirect · CRLF / HTTP-response
header injection · host-header injection (password-reset poisoning).

**Server-side, confirmed out-of-band (`--active --oob`):** **SSRF** and **XXE** are confirmed the real way — Xlook
runs a local callback listener, injects a canary URL, and reports a bug only when the target's server actually calls
it. Without `--oob` these are reported as *candidates* to verify, never as confirmed. (`--oob` works when the target
can reach the machine running Xlook; for internet targets use a public OOB service and `--collaborator`.)

**Access control & logic — leads, honestly labelled (a scanner cannot confirm these):** protected-looking pages that
load without a session (auth-bypass candidate) · object-reference parameters (`id=`, `uuid=`) flagged as IDOR
candidates to test with two accounts · price/quantity/coupon inputs listed as business-logic review leads. These
need a human; Xlook surfaces them but never claims them as findings.

**Misconfiguration & modern:** CORS that reflects any Origin (worse with credentials) · GraphQL introspection
enabled · subdomain takeover fingerprints for 15 services (GitHub Pages, S3, Heroku, Shopify, Fastly…) ·
missing security headers · insecure cookies · invalid TLS.

**Exposure & forgotten secrets:** exposed `.git` / `.env` / `.sql` dumps / backups · phpMyAdmin / Adminer ·
directory listing · phpinfo / server-status / Spring Actuator · **JavaScript source maps** · and secrets for 30+
providers left in JS/pages — AWS, Google, Stripe, GitHub, SendGrid, Mailgun, Twilio, Telegram, Discord, npm,
DigitalOcean, GitLab, Square, Shopify, OpenAI, Firebase, database URLs with passwords, and more.

### SQL injection & database checks (the core)

Inside mode analyses source code for SQL injection (Python AST + PHP/JS/Java patterns) and database passwords.
Outside mode, with `--active`, tests the live site:

| Technique | How it works |
|---|---|
| Error-based | sends `'` `"` `')` `';` and detects a database error message |
| Boolean-based blind | sends an always-TRUE and an always-FALSE condition and compares the pages (catches SQLi with no error) |
| Time-based blind (`--sqli-time`) | asks the database to pause (`SLEEP`) and measures the delay, confirmed twice to rule out a slow network |
| NoSQL (MongoDB) | operator injection (`[$ne]`) and broken-value probes |

It tests **URL parameters, POST form fields**, and (with `--sqli-headers`) HTTP headers. It also finds exposed
`phpMyAdmin` / `Adminer`, `.sql` dumps, and database credentials in config or JavaScript. Every SQLi finding is
**detection only** — Xlook confirms the parameter is injectable and never extracts data from the database.

**Fast:** requests run concurrently (`--workers`) under a shared rate limit (`--rate`, requests/second).
A scan that took ~30 s sequentially now runs in ~1–2 s against a typical site, ~10x fewer round-trips in wall time.

**Scales to big sites.** Xlook recognises that `/product/1`, `/product/2`, … are the *same* endpoint (URL
normalization), so it keeps only a few examples per URL shape and tests each (endpoint-shape, parameter) **once** —
the work grows with the number of *unique endpoints*, not pages. 500 product pages collapse to one injection point.
Caps and safety for large targets: `--max-pages`, `--max-points` (distinct injection points to test),
`--keep-per-template`, and automatic **WAF / rate-limit detection** — on repeated `403`/`429`/`503` it reports a
possible WAF and backs off. Page bodies are freed after the read phases to keep memory bounded. On a very large
target, scope Xlook to a section (path-prefix scope rule) and it tests representative endpoints rather than every URL.

**Extensible like nuclei:** a check is a JSON file. Drop your own in a folder and pass `--templates DIR`:

```json
{
  "id": "my-check",
  "severity": "high",
  "category": "exposed_file",
  "title": "Secrets file reachable",
  "why": "...", "fix": "...",
  "request": { "path": "/secrets.json", "method": "GET" },
  "matchers_condition": "and",
  "matchers": [
    { "type": "status", "status": [200] },
    { "type": "regex", "part": "body", "regex": "api[_-]?key" }
  ]
}
```

**Safety by design — this is what keeps bug-bounty work legal and payable:**

* **Scope-locked.** Every request is checked against your scope file first; out-of-scope and
  private/localhost hosts are refused outright, redirects included. There is no flag to disable this.
* **Polite.** Rate-limited, total-request-capped, honest `User-Agent`.
* **Detection, not exploitation.** Active checks send harmless probes and read the response. Xlook never
  logs in, never submits forms, never extracts data (no UNION dumps, no blind data exfiltration).
* **Verify before you report.** Every finding carries a "how to verify by hand" checklist. Programs only pay
  for findings you confirm yourself.

### Reports

Every scan writes a set of reports into the output folder (`-o`, default `./xlook_report/`):

| File | What it is |
|---|---|
| `report.html` | Visual report — summary, letter grade, every finding with severity, CWE, validation status, evidence and fix |
| `report.md` | The full report as clean Markdown, **paste-ready** into a bug-bounty submission form |
| `findings/NN-*.md` | **One Markdown file per finding**, for programs that take one report at a time |
| `report.json` | Machine-readable, for diffing runs or feeding other tools |
| `report_drafts.txt` | Older plain-text disclosure drafts |

Each finding in the Markdown reports is written to **convince a triager**: a suggested **CVSS 3.1 vector**
(e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`) and base score, the CWE, the validation status, the
evidence Xlook observed, a per-class **impact** statement, and the remediation. Two spots are left as
**`[bracketed]` placeholders** on purpose — your manual proof-of-concept and the exact impact you proved.
That is the part that earns the bounty, and the part a tool must not fake: Xlook detects and drafts; you
verify and prove.

### Validation engine — fewer false positives

A raw active check is only a *suspicion*: the page answered in a way that might mean a bug — but a page can answer
that way innocently (it echoes every input, it always contains the word "error", it is just slow). Those are false
positives, and false positives are what get bug-bounty reports **rejected**. Before Xlook trusts any active
finding it re-tests it two ways:

* **Reproduce** — run the exact confirming probe again. A real bug repeats; a fluke often does not.
* **Control** — send a *benign* value and confirm the danger signal is **absent**. If the signal appears even
  without the attack, the input did not cause it — it is the page's normal behaviour, not a vulnerability.

Each finding then carries a **validation status** you can paste straight into a report:

| Status | Meaning |
|---|---|
| **Validated** | reproduced, and a clean control test proved the signal only appears when injected |
| **Suspected** | detected but not fully reproducible — verify by hand |
| **Observation** | low-confidence lead, manual verification required |

Examples of the control test: error-based SQLi is dropped if a normal value still shows the database error;
boolean-blind SQLi is demoted if the page changes on *identical* input (non-deterministic pages can't be trusted);
template injection must evaluate **two** different calculations (`7*7=49` **and** `8*8=64`), not a stray "49";
reflected XSS is only trusted if the dangerous characters appear *solely* when injected. Xlook also profiles the
host first — if it returns `200` for pages that don't exist (a "soft 404"), exposed-file findings are downgraded
until you confirm the file is real.

### Wider recon & crawl breadth

Xlook does not only follow links. Before it crawls it gathers seed URLs from the places real targets leak them:

* **`robots.txt` and `sitemap.xml`** — parsed for `Disallow`/`Allow` paths and `<loc>` entries, so pages that are
  listed but never linked (an `/admin` area, a staged `/hidden-page`) still get crawled.
* **Wayback Machine (`--wayback`)** — pulls historical URLs the site exposed in the past; many old, forgotten
  endpoints are still live. Every URL is scope-checked before use.
* **OpenAPI / Swagger** — if the site exposes a spec, Xlook reads it and adds every documented route and parameter
  to the test surface (and reports the exposed spec itself).
* **Technology fingerprint** — reports the detected stack so you know what you are testing.

### Persistence & audit trail (`--save DIR`)

For real bug-bounty work you need a record of exactly what you sent and a way to re-scan later.

* **`audit.log`** — every request, every scope decision (including refusals) and every finding, one JSON object per
  line. This is your proof that you stayed in scope and never attacked out-of-bounds — the record a program asks for
  if a scan is ever questioned.
* **`project.json`** — the full result saved so you can reopen it or compare runs.
* **Diffing** — re-scan the same target later and Xlook can tell you which findings are **new** and which are
  **resolved**, so you only re-report what changed.

### Authentication & access mapping

* **Auth surface** — Xlook documents the login, register, password-reset, logout and MFA endpoints and the session
  cookies it sees, so you know how the app authenticates before you test it.
* **Two-account IDOR (`--cookie-a`, `--cookie-b`)** — the honest way to test broken access control. Give Xlook a
  session cookie for two different accounts; it requests the same object-reference endpoints as each and flags any
  that return **the same object to both accounts** — a real IDOR lead, confirmed by comparison rather than guessed.
  Without two accounts, object-reference parameters are still listed as IDOR *candidates* to test by hand.
* **Authorization role matrix (`--role NAME=COOKIE`)** — broken access control is the **#1** most-reported web bug
  (OWASP A01). Give Xlook a session cookie for each privilege level — e.g. `--role user=SESSIONID=abc
  --role admin=SESSIONID=xyz` — and it tests every discovered and sensitive endpoint as **each role plus
  anonymous**, then flags two things: **missing authentication** (the public reaches an admin/internal endpoint) and
  **privilege escalation** (a normal user reaches an admin-only endpoint the public cannot). Detection-only — you
  supply the cookies, Xlook never logs in — and the validation engine's control test (does the same request with *no*
  session also succeed?) keeps out false alarms.

### Session security

A pro attacker rarely guesses your password — they steal or guess your **session**. Xlook checks what makes that
possible: the passive checks already flag session cookies missing `HttpOnly` / `Secure` / `SameSite` (which let an
XSS bug steal the cookie, or let it travel over HTTP, or expose it to CSRF), and this engine adds **weak-token
detection** — a session id that is short, all digits, or low-entropy can be *guessed*, letting an attacker ride a
valid session with no password at all. Fully passive (it just reads `Set-Cookie`). Session fixation and post-login
rotation need a real login, so they stay manual.

### File-upload security

The dangerous bug is an **unrestricted upload**: if a site accepts a `.php` file and then serves it, an attacker
uploads a *webshell* and runs commands on the server. Xlook tests this **safely** — it finds upload forms, and with
`--active` it uploads **one harmless `.txt` marker file** (never anything executable), checks whether the server
accepts it, and if the response reveals where it landed, fetches that URL to see whether uploads are **publicly
reachable** (the precondition for a webshell). It never uploads a webshell or runs anything — confirming real code
execution is a manual step done with the program's permission.

### Login & authentication security

Login, registration and password-reset pages get their own checks — several real, paid weaknesses are findable
*without* attacking the login:

* **Account enumeration** — the page reveals whether an email or username exists ("no account with that email")
  instead of a generic reply, letting an attacker build a list of valid users. Xlook sends **one** request with an
  obviously fake, non-existent identity and checks the wording. (Runs with `--active`.)
* **Credentials in the URL** — a login form that submits with `GET` puts the password in the address bar, logs and
  browser history. (Passive.)
* **Login over plain HTTP** — credentials sent without TLS. (Passive.)
* **Missing brute-force protection** — raised as a **manual** check. Xlook will *not* hammer the login with guesses —
  that's an attack and against program rules — so it flags this for you to verify by hand.

Detection-only by design: it fills forms with a fake, non-existent identity, never brute-forces, never uses real or
default credentials, and never needs to log in.

### Optional: browser-based client-side engine (`--browser`)

Xlook's core reads JavaScript as *text*. Some bugs only appear when the JS actually **runs** in a browser — above
all **DOM-based XSS**, where the page's own script copies attacker input (often `location.hash`, which the server
never even sees) into the page as HTML. With `--browser`, Xlook drives a real headless Chromium to render each page,
test for DOM XSS with an inert marker element (no script executes), follow JS-rendered links, and scan the
*rendered* page for secrets a text-only scan would miss.

This is the **one optional dependency** — the core stays install-free. Turn it on with:

```
pip install playwright
python -m playwright install chromium
python -m xlook outside https://example.com --scope scope.txt --active --browser
```

Without Playwright installed, `--browser` prints a short install hint and the rest of the scan runs normally. It
stays detection-only and scope-locked: every navigation is scope-checked, off-scope requests are aborted, and it
never submits forms, logs in, or clicks destructive controls.

### Command injection detection

OS command injection (CWE-78) is a top route to remote code execution. Xlook detects the *sink* the same safe way it
does blind SQLi — with a harmless canary, never a real command. With `--oob` it injects a payload that would fetch a
unique Xlook URL (`curl`/`wget`) if it reached a shell, and confirms from the callback. With `--sqli-time` it injects
a `sleep` payload and confirms from the timing (plus a zero-second control). It never runs a destructive command —
confirming actual code execution is your manual, authorized step.

### Insecure deserialization leads

Insecure deserialization (CWE-502) can mean RCE, but confirming it requires firing a gadget chain — that's
exploitation, and Xlook won't. Instead it safely **spots** serialized data the client can tamper with (cookies,
parameters, hidden fields, response bodies) — Java (`rO0AB`/`AC ED`), .NET BinaryFormatter, PHP, Ruby Marshal — and
flags it as a lead to test by hand.

### HTTP method testing

Xlook sends a safe `OPTIONS` request and reads the advertised `Allow` header. It flags **TRACE** (Cross-Site
Tracing) and **PUT/DELETE/PATCH** (possible unauthenticated write or delete), once per host. It never *sends* those
methods — they change or destroy data — so verifying write access is your manual step.

### HTTP parameter pollution & null-origin CORS

Parameter pollution: Xlook sends a parameter twice with two markers and flags when the app processes both (a
filter/WAF-bypass lead). Null-origin CORS: on top of the reflect-any-origin check, Xlook also tests `Origin: null`,
which any attacker page can produce from a sandboxed iframe — a credentialed `null` allowance exposes user data.

### Content-type manipulation & API version testing

Content-type manipulation: the XXE engine forces `application/xml` onto endpoints that normally speak JSON or form
data (API routes, form actions), so a JSON endpoint that *also* parses XML is caught as XXE via content-type
confusion — confirmed out-of-band with `--oob`, never by reading real files.

API version testing: Xlook spots a version marker in the URLs it found (`/v2/`, `/api/v3/…`) and checks whether
older versions (`/v1`, `/v0`) still respond. Old versions often miss fixes added later, so a reachable one is a lead.

### Reporting to the company — the right way

Bug-bounty money comes from **programs** (Standoff 365, HackerOne, Bugcrowd…): the company defines the scope, rules
and payment in advance, you test under that authorization, and you submit the report **inside the platform** — the
`report.md` and per-finding files above are made for that. Xlook does **not** auto-email companies or ask for money:
unsolicited "I found a bug, pay me" mail is treated as extortion and is the fastest way to get banned or sued. Two
features keep you on the right side:

* **Disclosure-channel detection** — Xlook checks each target for a published security contact
  (`/.well-known/security.txt`, RFC 9116) and bug-bounty-program signals, and tells you the authorized channel: report
  *through the program*, or email the *published* `security@` contact, or — if nothing is published — **do not
  cold-contact them**.
* **Coordinated-disclosure email drafter** — writes a polished, professional report email (`disclosure_email.txt`)
  that **you review and send yourself**, only to a published contact. It introduces you as a researcher (fill
  `researcher.json` once), reports in good faith, and at most says you'd welcome being considered if they run a
  program — it **never demands payment**, and it never sends anything itself.

### Scope file

```
example.com            # the host AND its sub-domains
*.example.com          # sub-domains only
=app.example.com       # exactly this host
https://example.com/api/   # only URLs under this path
!admin.example.com     # NEVER test this, even if a rule above allows it
```

## Tests

```
python -m unittest discover tests -v
```

122 tests (the 3 browser-engine tests skip automatically if Playwright isn't installed). Inside mode: a practice
shop (`xlook/lab/shop_source.py`) with 26 planted mistakes in PHP, JavaScript,
Java and Python plus a secret committed then deleted in git history. Outside mode: a local practice website
(`xlook/lab/vuln_site.py`) with one of every issue above, and a hardened twin. The tests require every planted
issue to be found, both fixed twins to produce **zero** findings, the scope guard to refuse out-of-scope and
private hosts, the recon sources (`robots.txt`, `sitemap.xml`, Wayback, OpenAPI), fingerprint, persistence/audit
and two-account IDOR engines to work against the lab and mocked data, and concurrency to be faster than
sequential on a site with latency. Fake keys are assembled at run time, so none are stored in this repository.

## Built with

Built with Claude (Anthropic) as an AI coding assistant, which wrote most of the code. Mohamed Hedi Mahroug set the
goals, ran and tested the tool, checked the results and learned how each part works.

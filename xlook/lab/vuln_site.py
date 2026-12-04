"""A deliberately vulnerable practice website for outside mode.

It runs locally (http://127.0.0.1:PORT) using only Python's standard library,
so `python -m xlook outside --demo` has a safe, legal target that contains one
of every problem the scanner looks for. A second "secure" mode serves the same
site with all problems fixed, to prove the scanner does not cry wolf.

Nothing here touches a real network or database; the "database" is a dict and
the SQL "error" is a canned string. Fake secrets are assembled from pieces.
"""
import html
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

_UPLOADS = {}          # in-memory store for the practice upload endpoint

AWS = "AKIA" + "J3Q7" + "JALP" + "2M4X" + "K9RT"
GOOGLE = "AIza" + "SyD-" + "1a2B3c4D5e6F7g8H9i0J" + "kLmNoPq"
SENDGRID = "SG." + "aB3dEfGhIjKlMnOpQrStUv" + "." + "wXyZ0123456789aBcDeFgHiJkLmNoPqRsTuVwXyZ01a"

PRODUCTS = {"1": "Red Shoes", "2": "Blue Hat", "3": "Green Bag"}

APP_JS = f"""// shop front-end
const API = "/api";
const GOOGLE_MAPS_KEY = "{GOOGLE}";
const AWS_UPLOAD_KEY = "{AWS}";
const SENDGRID_KEY = "{SENDGRID}";
fetch(API + "/products").then(r => r.json());
//# sourceMappingURL=/static/app.js.map
"""

ENV_FILE = "DB_HOST=db.internal\nDB_USER=shop\nDB_PASSWORD=Sh0pAdm1n2026!\nSECRET_KEY=3f9a1c7e5b2d8f04\n"
GIT_CONFIG = "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = git@github.com:shop/shop.git\n"


class _Handler(BaseHTTPRequestHandler):
    secure = False

    def log_message(self, *a):
        pass

    def handle_one_request(self):
        try:
            super().handle_one_request()
        except (BrokenPipeError, ConnectionResetError):
            self.close_connection = True   # client hung up early; that is normal during a scan

    def _send(self, *a, **k):
        try:
            self._do_send(*a, **k)
        except (BrokenPipeError, ConnectionResetError):
            pass

    # -- helpers ----------------------------------------------------------
    def _do_send(self, status, body, ctype="text/html", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        if not self.secure:
            self.send_header("Server", "Apache/2.4.49 (Unix) PHP/7.4.3")   # version disclosure
            self.send_header("X-Powered-By", "PHP/7.4.3")
            self.send_header("Set-Cookie", "SESSIONID=abc123; Path=/")       # no HttpOnly/Secure
            origin = self.headers.get("Origin")
            if origin:                                                       # reflects ANY origin (bad)
                self.send_header("Access-Control-Allow-Origin", origin)
                self.send_header("Access-Control-Allow-Credentials", "true")
            else:
                self.send_header("Access-Control-Allow-Origin", "*")
        else:
            self.send_header("Server", "web")
            for h, v in (("Content-Security-Policy", "default-src 'self'"), ("X-Content-Type-Options", "nosniff"),
                         ("X-Frame-Options", "DENY"), ("Strict-Transport-Security", "max-age=63072000"),
                         ("Referrer-Policy", "no-referrer")):
                self.send_header(h, v)
            self.send_header("Set-Cookie", "SESSIONID=9f2c1ab34de5670089abcdef12345678; "
                             "Path=/; HttpOnly; Secure; SameSite=Lax")   # long random token + flags
        for h, v in (extra or []):
            self.send_header(h, v)
        self.end_headers()
        self.wfile.write(data)

    def _origin(self):
        return f"http://{self.headers.get('Host', '127.0.0.1')}"

    def do_OPTIONS(self):
        allow = "GET, POST, OPTIONS" if self.secure else "GET, POST, PUT, DELETE, PATCH, TRACE, OPTIONS"
        self.send_response(204)
        self.send_header("Allow", allow)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def _cookie(self, name):
        for part in self.headers.get("Cookie", "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                if k.strip() == name:
                    return v.strip()
        return ""

    def do_GET(self):
        u = urlparse(self.path)
        path, q = u.path, parse_qs(u.query)
        r = self._route(path, q)
        if r is None:
            self._send(404, "<h1>404 Not Found</h1>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(length).decode("utf-8", "ignore") if length else ""
        form = {k: (v or [""])[0] for k, v in parse_qs(body).items()}
        u = urlparse(self.path)
        if u.path == "/api/search":                                  # error-based SQLi in a POST field
            kw = form.get("keyword", "")
            if not self.secure and "'" in kw:
                return self._send(500, "<b>SQL error:</b> You have an error in your SQL syntax near '" +
                                  html.escape(kw) + "' (MySQL)")
            return self._send(200, f"<h1>Results</h1><p>{html.escape(kw)}</p>")
        if u.path in ("/api", "/api/xml", "/upload", "/api/import"):  # XXE (incl. content-type confusion on JSON import)
            if "application/xml" in self.headers.get("Content-Type", "") or body.strip().startswith("<?xml"):
                if "<!DOCTYPE" in body and ("undefined_entity" in body or "&undefined" in body):
                    return self._send(500, "org.xml.sax.SAXParseException: undefined entity", "text/plain")
                if not self.secure:
                    m = re.search(r'<!ENTITY\s+\w+\s+SYSTEM\s+"([^"]+)"', body)
                    if m:
                        try:
                            import urllib.request as _u
                            _u.urlopen(m.group(1), timeout=2).read(50)   # resolves the external entity
                        except Exception:
                            pass
                return self._send(200, "<result>ok</result>", "application/xml")
            return self._send(400, "send XML")
        if u.path in ("/graphql", "/api/graphql"):                   # GraphQL introspection enabled
            if "__schema" in body and not self.secure:
                return self._send(200, '{"data":{"__schema":{"queryType":{"name":"Query"},'
                                  '"types":[{"name":"User"},{"name":"Secret"}]}}}', "application/json")
            if "__schema" in body:
                return self._send(400, '{"errors":[{"message":"introspection disabled"}]}', "application/json")
            return self._send(200, '{"data":{}}', "application/json")
        if u.path == "/avatar":
            if self.secure:                                              # secure: reject non-image uploads
                return self._send(403, "<h1>Rejected</h1><p>Only image files are allowed.</p>")
            m = re.search(r'filename="([^"]+)".*?\r\n\r\n(.*?)\r\n--', body, re.S)   # unrestricted: store anything
            if m:
                fname, content = m.group(1), m.group(2)
                _UPLOADS[fname] = content
                return self._send(200, f"<h1>Uploaded</h1><p>Saved to /avatars/{html.escape(fname)}</p>")
            return self._send(200, "<h1>Uploaded</h1>")
        if u.path == "/login":
            user = form.get("username", "")
            if not self.secure and user and user != "admin":            # leaks that the account does not exist
                return self._send(200, f"<h1>Login</h1><p>No account with that username '{html.escape(user)}'.</p>")
            return self._send(200, "<h1>Login</h1><p>Invalid username or password.</p>")   # generic (secure)
        if u.path == "/forgot":
            email = form.get("email", "")
            if not self.secure and email and "@example.test" not in email:  # leaks which emails are registered
                return self._send(200, f"<h1>Reset</h1><p>No account is registered with that email: "
                                  f"{html.escape(email)}.</p>")
            return self._send(200, "<h1>Reset</h1><p>If that email exists, a reset link has been sent.</p>")
        self._send(404, "<h1>404 Not Found</h1>")

    # -- routes -----------------------------------------------------------
    def _route(self, path, q):
        if path == "/":
            host_line = "" if self.secure else f'<p>Site: {self.headers.get("Host", "")}</p>'   # reflects Host header
            return self._send(200, '<html><head><title>Demo Shop</title><script src="/static/app.js"></script></head>'
                              '<body><h1>Demo Shop</h1>' + host_line + '<a href="/product?id=1">Red Shoes</a> '
                              '<a href="/search?q=shoes">Search</a> <a href="/item?id=1">Item</a> '
                              '<a href="/track?id=1">Track</a> <a href="/download?file=readme.txt">Download</a> '
                              '<a href="/greet?name=guest">Greet</a> <a href="/set?lang=en">Lang</a> '
                              '<a href="/fetch?url=https://api.myshop.test/ping">Preview</a> '
                              '<a href="/account">Account</a> <a href="/order?id=1001&amp;price=20">Order</a> '
                              '<a href="/api/profile?id=1">Profile</a> '
                              '<a href="/login">Login</a> <a href="/forgot">Forgot</a> <a href="/avatar">Upload</a> '
                              '<a href="/ping?host=localhost">Ping</a> <a href="/cart">Cart</a> '
                              '<a href="/multi?p=all">Filter</a> <a href="/api/v2/status">API v2</a> '
                              '<a href="/api/search">API search</a> '
                              '<a href="/go?next=/">Home</a></body></html>')
        if path == "/static/app.js":
            js = "// shop front-end\nconst API='/api';\nfetch(API+'/products').then(r=>r.json());\n" if self.secure else APP_JS
            return self._send(200, js, "application/javascript")

        if path == "/product":
            pid = (q.get("id") or [""])[0]
            name = PRODUCTS.get(pid)
            if name is None and not self.secure and "'" in pid:   # SQL error disclosure
                return self._send(500, "<b>SQL error:</b> You have an error in your SQL syntax near '" +
                                  html.escape(pid) + "' at line 1 (MySQL)")
            return self._send(200, f"<h1>Product</h1><p>{html.escape(name or 'unknown')}</p>")

        if path == "/search":
            term = (q.get("q") or [""])[0]
            if self.secure:
                return self._send(200, f"<h1>Results for {html.escape(term)}</h1>")
            return self._send(200, f"<h1>Results for {term}</h1>")    # reflected unescaped -> XSS

        if path == "/item":                                           # BLIND boolean SQLi (no error shown)
            raw = (q.get("id") or ["1"])[0]
            if self.secure:
                found = raw.isdigit() and raw in PRODUCTS
            else:
                # simulate: SELECT ... WHERE id=<raw>. TRUE-ish condition -> row, FALSE -> none.
                low = raw.lower().replace(" ", "")
                falsey = "1=2" in low or "'1'='2" in low or "1'='2" in low
                found = (raw.split("'")[0].split(" ")[0] in PRODUCTS) and not falsey
            return self._send(200, "<h1>Item</h1><p>Found: Red Shoes</p>" if found else "<h1>Item</h1><p>No item.</p>")

        if path == "/track":                                          # TIME-based blind SQLi
            raw = (q.get("id") or ["1"])[0]
            if not self.secure:
                m = re.search(r"(?:sleep|pg_sleep|waitfor delay '0:0:)\s*\(?\s*'?(\d+)", raw, re.I)
                if m:
                    import time as _t
                    _t.sleep(min(int(m.group(1)), 4))
            return self._send(200, "<h1>Tracking</h1><p>ok</p>")

        if path == "/download":                                       # PATH TRAVERSAL / LFI
            f = (q.get("file") or ["readme.txt"])[0]
            if self.secure:
                if ".." in f or "/" in f or "\\" in f:
                    return self._send(400, "bad file")
                return self._send(200, "file contents")
            if "etc/passwd" in f.replace("\\", "/").replace("%2f", "/").replace("%2e", "."):
                return self._send(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
                                  "text/plain")
            return self._send(200, f"Contents of {html.escape(f)}")

        if path in ("/.well-known/security.txt", "/security.txt"):   # published disclosure channel
            return self._send(200, "Contact: mailto:security@shop.example\n"
                              "Policy: https://shop.example/disclosure\nExpires: 2027-01-01T00:00:00Z\n", "text/plain")

        if path == "/api/v2/status":   # current API version (linked)
            return self._send(200, '{"version":"v2","status":"ok"}', "application/json")
        if path == "/api/v1/status":   # OLD API version still reachable on the vulnerable site
            if self.secure:
                return self._send(404, "<h1>404 Not Found</h1>")
            return self._send(200, '{"version":"v1","status":"deprecated but live"}', "application/json")

        if path == "/multi":         # HTTP PARAMETER POLLUTION: reflects all / first value of p
            vals = q.get("p") or [""]
            shown = ",".join(vals) if not self.secure else vals[0]   # vuln processes every copy
            return self._send(200, f"<h1>Filter</h1><p>Applied: {html.escape(shown)}</p>")

        if path == "/ping":          # COMMAND INJECTION: host goes to a shell `ping`
            host = (q.get("host") or [""])[0]
            if self.secure:
                if not re.fullmatch(r"[A-Za-z0-9.\-]{1,60}", host):
                    return self._send(400, "<h1>Invalid host</h1>")
                return self._send(200, f"<pre>PING {html.escape(host)}: 64 bytes</pre>")
            # vulnerable: simulate the shell running whatever was injected (sleep / fetch only)
            import time as _t, urllib.request as _u
            m = re.search(r"sleep\s+(\d+)", host)
            if m:
                _t.sleep(min(int(m.group(1)), 10))
            for cb in re.findall(r"https?://[^\s;|&`$()]+", host):
                try:
                    _u.urlopen(cb, timeout=3)
                except Exception:
                    pass
            return self._send(200, f"<pre>PING {html.escape(host)}</pre>")

        if path == "/internal/metrics":     # BROKEN ACCESS: sensitive data with no auth at all
            if self.secure and "admin" not in self._cookie("SESSIONID"):
                return self._send(401, "<h1>401 Unauthorized</h1>")
            return self._send(200, "<h1>Internal metrics</h1><pre>db_pool=20 cache_hits=9931 "
                              "secret_feature_flags=beta_payments,god_mode</pre>")

        if path == "/admin/panel":           # BROKEN ACCESS: any logged-in user reaches the admin panel
            sid = self._cookie("SESSIONID")
            if not sid:
                return self._send(302, "", extra=[("Location", self._origin() + "/login")])   # public: blocked
            if self.secure and sid != "admin":
                return self._send(403, "<h1>403 Forbidden</h1>")        # secure: only the admin role
            return self._send(200, "<h1>Admin panel</h1><p>Manage users, settings and billing.</p>")

        if path == "/cart":          # INSECURE DESERIALIZATION lead: serialized state in a hidden field
            state = ("rO0ABXNyABBqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwACRg"  # Java serialized (rO0AB...)
                     if not self.secure else "eyJjYXJ0IjpbXX0")             # secure: plain base64 JSON
            return self._send(200, "<h1>Cart</h1><form action='/checkout' method='post'>"
                              f"<input type='hidden' name='state' value='{state}'>"
                              "<button>Checkout</button></form>")

        if path == "/avatar":        # file-upload form (POST handler stores it)
            return self._send(200, "<h1>Upload avatar</h1><form action='/avatar' method='post' "
                              "enctype='multipart/form-data'><input name='file' type='file'>"
                              "<button>Upload</button></form>")

        if path.startswith("/avatars/"):   # uploaded files are served back (vuln: reachable)
            name = path[len("/avatars/"):]
            if not self.secure and name in _UPLOADS:
                return self._send(200, _UPLOADS[name], "text/plain")
            return self._send(404, "<h1>404 Not Found</h1>")

        if path == "/login":         # login form (POST handler checks enumeration)
            return self._send(200, "<h1>Login</h1><form action='/login' method='post'>"
                              "<input name='username' type='text'><input name='password' type='password'>"
                              "<button>Sign in</button></form>")

        if path == "/forgot":        # password-reset form (POST handler checks enumeration)
            return self._send(200, "<h1>Forgot password</h1><form action='/forgot' method='post'>"
                              "<input name='email' type='email'><button>Send reset link</button></form>")

        if path == "/dom":           # DOM-based XSS: client JS writes location.hash into the page
            sink = "textContent" if self.secure else "innerHTML"
            return self._send(200,
                "<h1>Welcome</h1><div id='out'></div>"
                "<script>document.getElementById('out')." + sink +
                " = decodeURIComponent(location.hash.slice(1));</script>")

        if path == "/blog":          # FALSE-POSITIVE TRAP: a tutorial page that always
            q.get("id")              # contains SQL-error text, no matter the input. A naive
            return self._send(200,   # scanner flags it; the validator's control test clears it.
                "<h1>Fixing: You have an error in your SQL syntax</h1>"
                "<p>This article explains the MySQL message 'check the manual that "
                "corresponds to your MySQL server version'. It is not a vulnerability.</p>")

        if path == "/greet":                                          # SSTI
            name = (q.get("name") or ["guest"])[0]
            if self.secure:
                return self._send(200, f"<h1>Hello {html.escape(name)}</h1>")
            # a real vulnerable template engine evaluates whatever arithmetic it is given
            rendered = re.sub(r"[\{\$#]\{\s*(\d+)\s*\*\s*(\d+)\s*\}\}?",
                              lambda m: str(int(m.group(1)) * int(m.group(2))), name)
            rendered = re.sub(r"\{\{\s*7\s*\*\s*'7'\s*\}\}", "7777777", rendered)
            return self._send(200, f"<h1>Hello {rendered}</h1>")       # template evaluates the expression

        if path == "/set":                                            # CRLF / header injection
            val = (q.get("lang") or ["en"])[0]
            extra = []
            if not self.secure:
                raw = self.path.split("lang=", 1)[-1]  # use the un-decoded value to allow CRLF
                for part in re.split(r"\r\n|%0d%0a|%0D%0A", raw):
                    if ":" in part and part is not raw:
                        k, v = part.split(":", 1)
                        extra.append((k.strip(), v.strip().split("&")[0]))
            return self._send(200, "<h1>ok</h1>", extra=extra)

        if path == "/graphql" or path == "/api/graphql":             # handled in POST
            return self._send(400, "use POST")

        if path == "/robots.txt":
            return self._send(200, "User-agent: *\nDisallow: /admin\nDisallow: /secret-backup/\n"
                              "Sitemap: " + self._origin() + "/sitemap.xml\n", "text/plain")

        if path == "/sitemap.xml":
            o = self._origin()
            return self._send(200, f'<?xml version="1.0"?><urlset><url><loc>{o}/product?id=2</loc></url>'
                              f'<url><loc>{o}/hidden-page?token=1</loc></url></urlset>', "application/xml")

        if path == "/openapi.json":
            if self.secure:                                           # hardened site keeps its spec private
                return self._send(404, "<h1>404 Not Found</h1>")
            return self._send(200, '{"openapi":"3.0.0","paths":{"/api/user":{"get":{"parameters":'
                              '[{"name":"id","in":"query"}]}},"/api/order":{"post":{"parameters":'
                              '[{"name":"q","in":"query"}]}}}}', "application/json")

        if path == "/static/app.js.map":                              # exposed source map
            if self.secure:
                return None
            return self._send(200, '{"version":3,"sources":["app.js"],"mappings":"AAAA"}', "application/json")

        if path == "/fetch":                                          # SSRF: server fetches a URL param
            target = (q.get("url") or [""])[0]
            if self.secure:
                if not target.startswith("https://api.myshop.test/"):   # allow-list only
                    return self._send(400, "blocked")
            if target.startswith(("http://", "https://")):
                try:
                    import urllib.request as _u
                    _u.urlopen(target, timeout=2).read(100)             # the vulnerable fetch
                except Exception:
                    pass
            return self._send(200, "<h1>Preview</h1><p>fetched</p>")

        if path == "/account":                                        # broken access control
            if self.secure and "SESSIONID" not in self.headers.get("Cookie", ""):
                return self._send(302, "", extra=[("Location", "/login")])
            return self._send(200, "<h1>My Account</h1><p>Welcome back. Balance: $42. "
                              "<a href='/logout'>Log out</a></p>")

        if path == "/order":                                          # IDOR + business-logic leads (id, price)
            oid = (q.get("id") or ["1001"])[0]
            price = (q.get("price") or ["20"])[0]
            return self._send(200, f"<h1>Order {html.escape(oid)}</h1><p>Total: ${html.escape(price)}</p>")

        if path == "/api/profile":                                    # two-account IDOR: no ownership check
            uid = (q.get("id") or ["1"])[0]
            if self.secure:                                           # secure: only your own profile
                cookie = self.headers.get("Cookie", "")
                owner = "1" if "SESSIONID=aaa" in cookie else "2" if "SESSIONID=bbb" in cookie else None
                if owner != uid:
                    return self._send(403, "forbidden")
            return self._send(200, f'{{"id":{html.escape(uid)},"email":"user{html.escape(uid)}@shop.test",'
                              '"card":"**** 4242"}', "application/json")

        if path == "/go":                                             # open redirect
            nxt = (q.get("next") or ["/"])[0]
            if self.secure and not nxt.startswith("/"):
                return self._send(400, "bad redirect")
            return self._send(302, "", extra=[("Location", nxt)])

        if path == "/login":
            return self._send(200, '<form method="post" action="/login">'
                              '<input name="user"><input type="password" name="pass">'
                              '<input type="hidden" name="csrf" value="x"></form>')

        if path == "/api/search":                                    # a POST form that reaches SQL
            return self._send(200, '<form method="post" action="/api/search"><input name="keyword"></form>')

        if path in ("/admin", "/admin/"):                            # exposed admin panel
            if self.secure:
                return self._send(403, "<h1>403 Forbidden</h1>")
            return self._send(200, "<h1>Admin Panel</h1><p>Welcome back, administrator.</p>")

        if path == "/phpmyadmin/":                                   # exposed DB panel
            if self.secure:
                return None
            return self._send(200, "<title>phpMyAdmin</title><h1>phpMyAdmin 5.1.0</h1>")

        if path in ("/.env", "/.git/config", "/backup.zip", "/config.php.bak", "/phpinfo.php"):
            if self.secure:
                return None
            if path == "/.env":
                return self._send(200, ENV_FILE, "text/plain")
            if path == "/.git/config":
                return self._send(200, GIT_CONFIG, "text/plain")
            if path == "/phpinfo.php":
                return self._send(200, "<title>phpinfo()</title><h1>PHP Version 7.4.3</h1>")
            return self._send(200, "PK\x03\x04 backup", "application/zip")

        if path == "/uploads/":                                      # directory listing
            if self.secure:
                return self._send(403, "forbidden")
            return self._send(200, "<title>Index of /uploads</title><h1>Index of /uploads</h1>"
                              "<a href='invoice1.pdf'>invoice1.pdf</a>")
        return None


class SecureHandler(_Handler):
    secure = True


class _Site(ThreadingHTTPServer):
    daemon_threads = True

    def shutdown(self):            # close the listening socket too, no leaked fd
        super().shutdown()
        self.server_close()


def serve(secure=False, port=0):
    """Start the practice site in a background thread. Returns (server, base_url).
    Call server.shutdown() when done."""
    handler = SecureHandler if secure else _Handler
    srv = _Site(("127.0.0.1", port), handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    return srv, f"http://127.0.0.1:{srv.server_address[1]}"

"""Out-of-band (OOB) listener - how SSRF and XXE are really confirmed.

Some bugs are "blind": the target's SERVER makes a hidden request, and you never
see it in the page. To catch those, you give the target a URL that points at a
server YOU control, then watch whether that server gets a hit. If it does, the
bug is confirmed - the target fetched your URL.

Xlook runs that server itself: a tiny HTTP listener on the machine you run Xlook
on. Each test injects a URL like  http://<your-ip>:<port>/<random-token> . When a
request for that token arrives, Xlook knows which injection caused it.

When it works:
  * the practice lab (target and listener are both on your computer) - always;
  * a target that can reach your computer over the network.
When it does NOT work: an internet target that cannot reach your home computer
(no public IP). For those, use a public OOB service (e.g. interactsh) and pass
its domain with --collaborator; Xlook then only reports which payloads it sent,
for you to check there. Xlook never sends your data anywhere - the canary URLs
carry only a random token.
"""
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HITS = {}            # token -> first hit time (shared with the handler)
_LOCK = threading.Lock()


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _record(self):
        token = self.path.strip("/").split("/")[0].split("?")[0]
        if token:
            with _LOCK:
                HITS.setdefault(token, time.time())
        body = b"ok"
        try:
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except OSError:
            pass

    do_GET = _record
    do_POST = _record
    do_PUT = _record


class Listener:
    """Context manager. `url(token)` builds a canary URL; `was_hit(token)` says
    whether the target called it."""
    def __init__(self, host_ip=None):
        self.host_ip = host_ip or _local_ip()
        self.srv = None
        self.port = None

    def __enter__(self):
        self.srv = ThreadingHTTPServer(("0.0.0.0", 0), _Handler)
        self.srv.daemon_threads = True
        self.port = self.srv.server_address[1]
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        return self

    def __exit__(self, *a):
        if self.srv:
            self.srv.shutdown()
            self.srv.server_close()

    @property
    def domain(self):
        return f"{self.host_ip}:{self.port}"

    def url(self, token):
        return f"http://{self.host_ip}:{self.port}/{token}"

    def was_hit(self, token, wait=0.0):
        deadline = time.time() + wait
        while True:
            with _LOCK:
                if token in HITS:
                    return True
            if time.time() >= deadline:
                return False
            time.sleep(0.1)


def _local_ip():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()

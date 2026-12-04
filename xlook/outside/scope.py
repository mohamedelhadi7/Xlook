"""Scope guard: the safety rail of outside mode.

A "scope" is the list of hosts a bug-bounty program says you are allowed to
test. Testing anything else is illegal, so Xlook refuses to send a single
request to a host that is not in scope. There is no flag to turn this off.

A scope file is plain text, one rule per line:

    example.com            # the host AND all its sub-domains (what most programs mean)
    *.example.com          # only sub-domains, not the apex
    =app.example.com       # EXACTLY this host, no sub-domains
    https://example.com/api/   # only URLs under this path
    !admin.example.com     # NEVER test this (out of scope), even if a rule above allows it
    # lines starting with # are comments

Rules are matched against the host (and path). A '!' line always wins, so you
can allow a whole domain but carve out the parts the program excludes.
"""
import ipaddress
import re
from urllib.parse import urlparse

PRIVATE_NOTE = ("refuses to scan private/localhost addresses in outside mode unless the scope file lists them, "
                "so it cannot be pointed at an internal network by accident")


class Scope:
    def __init__(self, allow, deny, allow_private=False):
        self.allow = allow            # list of (kind, value) ; kind in {host, subdomains, wildcard, prefix}
        self.deny = deny              # list of (kind, value)
        self.allow_private = allow_private

    # ---- building -------------------------------------------------------
    @classmethod
    def from_lines(cls, lines):
        allow, deny = [], []
        for raw in lines:
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            target = deny if line.startswith("!") else allow
            target.append(cls._parse_rule(line.lstrip("!").strip()))
        return cls(allow, deny)

    @classmethod
    def from_file(cls, path):
        with open(path, encoding="utf-8") as f:
            return cls.from_lines(f.readlines())

    @classmethod
    def single(cls, url, include_subdomains=False):
        """Scope built from one URL (for `--target URL` without a scope file)."""
        host = urlparse(url if "//" in url else "https://" + url).hostname or url
        kind = "subdomains" if include_subdomains else "exact"
        s = cls([(kind, host.lower())], [])
        if _is_private(host):
            s.allow_private = True   # the user explicitly named this host
        return s

    @staticmethod
    def _parse_rule(rule):
        if rule.startswith("="):                 # exact host only
            return ("exact", rule[1:].lower())
        if "/" in rule and ("//" in rule or rule.split("/")[0].count(".")):
            p = urlparse(rule if "//" in rule else "https://" + rule)
            if p.path and p.path != "/":
                return ("prefix", (p.hostname or "").lower() + p.path.rstrip("/") + "/")
            return ("subdomains", (p.hostname or "").lower())
        if rule.startswith("*."):
            return ("wildcard", rule[2:].lower())
        return ("subdomains", rule.lower())      # bare host = host + sub-domains

    # ---- matching -------------------------------------------------------
    @staticmethod
    def _host_match(kind, value, host):
        if kind in ("exact", "prefix"):
            return host == value.split("/")[0]
        if kind == "subdomains":           # host and all sub-domains
            return host == value or host.endswith("." + value)
        if kind == "wildcard":             # sub-domains only
            return host.endswith("." + value)
        return False

    def allows(self, url):
        """(ok, reason). ok=False means: do not send any request to this URL."""
        p = urlparse(url if "//" in url else "https://" + url)
        host = (p.hostname or "").lower()
        if not host:
            return False, "no host in URL"
        if _is_private(host) and not self.allow_private:
            return False, f"{host} is a private/loopback address and is not in the scope file"
        full = host + p.path
        for kind, value in self.deny:
            if self._host_match(kind, value, host) or (kind == "prefix" and full.startswith(value)):
                return False, f"{host} is explicitly OUT of scope (! rule)"
        for kind, value in self.allow:
            if kind == "prefix":
                if full.startswith(value) or (host == value.split("/")[0] and p.path in ("", "/")):
                    return True, ""
            elif self._host_match(kind, value, host):
                return True, ""
        return False, f"{host} is not listed in the scope file"

    def hosts(self):
        return sorted({v.split("/")[0] for _k, v in self.allow})


def _is_private(host):
    try:
        return ipaddress.ip_address(host).is_private or ipaddress.ip_address(host).is_loopback
    except ValueError:
        return host in ("localhost", "localhost.localdomain") or host.endswith((".localhost", ".local", ".internal", ".test"))


class ScopeError(Exception):
    """Raised when something tries to reach a URL the scope forbids."""

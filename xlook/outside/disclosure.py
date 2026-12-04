"""Find the RIGHT way to report findings to a target (detection-only).

Before you contact anyone, you need to know the authorized channel:
  * a published security contact - /.well-known/security.txt (RFC 9116);
  * a bug-bounty / vulnerability-disclosure program (HackerOne, Bugcrowd,
    Intigriti, YesWeHack, Standoff 365, or the company's own /security page);
  * or nothing published - in which case you should NOT cold-contact them, and
    certainly never ask for payment.

This module only reads what the site already publishes. It returns a channel
summary (used by the email drafter) and an info finding for the report.
"""
import re
from urllib.parse import urlparse

from ..findings import finding

SECURITY_TXT_PATHS = ["/.well-known/security.txt", "/security.txt"]
PROGRAM_HOSTS = ["hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com",
                 "standoff365.com", "bugbounty", "hackenproof.com"]
PROGRAM_WORDS = re.compile(r"bug\s*bounty|vulnerability disclosure|responsible disclosure|security\.txt", re.I)


def _parse_security_txt(text):
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("#") or ":" not in line:
            continue
        k, v = line.split(":", 1)
        k = k.strip().lower()
        if k in ("contact", "policy", "encryption", "acknowledgments", "acknowledgements"):
            out.setdefault(k, []).append(v.strip())
    return out


def find_channel(client, inventory, log=None):
    """Return (channel_dict, findings). channel_dict feeds the email drafter."""
    log = log or (lambda *a: None)
    origins = sorted({f"{urlparse(p.final_url).scheme}://{urlparse(p.final_url).netloc}"
                      for p in inventory.get("pages", [])})
    channel = {"security_txt": None, "contacts": [], "program": None, "advice": ""}

    # 1) security.txt
    for origin in origins:
        for path in SECURITY_TXT_PATHS:
            url = origin + path
            if not client.scope.allows(url)[0]:
                continue
            try:
                r = client.get(url)
            except Exception:  # noqa: BLE001
                continue
            if r is not None and r.status == 200 and r.body and "contact" in r.body.lower():
                parsed = _parse_security_txt(r.body)
                if parsed.get("contact"):
                    channel["security_txt"] = url
                    channel["contacts"] = parsed["contact"]
                    channel["policy"] = (parsed.get("policy") or [None])[0]
                    break
        if channel["security_txt"]:
            break

    # 2) program signals in links / page text
    for p in inventory.get("pages", []):
        body = (getattr(p, "body", "") or "").lower()
        for host in PROGRAM_HOSTS:
            if host in body:
                channel["program"] = host
                break
        if channel["program"]:
            break
        if not channel.get("program_hint") and PROGRAM_WORDS.search(body):
            channel["program_hint"] = True

    # advice + a report finding
    out = []
    if channel["program"]:
        channel["advice"] = (f"This target references a bug-bounty/disclosure program ({channel['program']}). "
                             "Report THROUGH that program - that is where payment and legal safe-harbor come from. "
                             "Do not email the company directly or ask for payment outside the program.")
    elif channel["security_txt"]:
        channel["advice"] = (f"The site publishes a security contact ({', '.join(channel['contacts'])}). You may send a "
                             "good-faith coordinated-disclosure report there. Do NOT demand payment; at most mention you "
                             "would welcome being considered if they run a program.")
    elif channel.get("program_hint"):
        channel["advice"] = ("The site mentions a security/disclosure policy but no machine-readable channel was found. "
                             "Look for their program or security page and report through it; do not demand payment.")
    else:
        channel["advice"] = ("No published security contact or program was found. Do NOT cold-contact this company or "
                             "ask for payment - unsolicited 'pay me' emails are treated as extortion. Only test and "
                             "report where a program invites you.")

    out.append(finding("info", "info_leak", "How to report these findings (disclosure channel)",
                      channel["advice"],
                      "Use the authorized channel above. Never demand payment; practice coordinated disclosure.",
                      origins[0] + "/" if origins else "", evidence=(channel["security_txt"] or channel["program"] or "none"),
                      confidence="confirmed"))
    log(f"      disclosure channel: {channel['program'] or channel['security_txt'] or 'none published'}")
    return channel, out

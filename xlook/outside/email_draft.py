"""Professional coordinated-disclosure email DRAFTER (not a sender).

This writes a polished, humble, human report email that YOU review and send
yourself, from your own inbox, ONLY to a published security contact. It never
sends anything, and it never demands payment - it practices coordinated
disclosure and, at most, says you would welcome being considered if the company
runs a program. That line is what separates a respected researcher from a
"beg-bounty" shakedown.

Your details come from a researcher profile (a small JSON file you fill once), so
no personal data is baked into the tool.
"""
import json
import os
from urllib.parse import urlparse

from ..report import cvss_for

DEFAULT_PROFILE = {
    "name": "<YOUR NAME>",
    "title": "Independent cybersecurity researcher (web & network security)",
    "email": "<your-email@example.com>",
    "links": "",
    "bio": "I'm an independent cybersecurity researcher focused on web and network security, who reports "
           "issues to organisations in good faith so they can be fixed.",
}


def load_profile(path=None):
    """Load the researcher profile JSON, or return the placeholder template."""
    path = path or "researcher.json"
    if os.path.exists(path):
        try:
            with open(path, encoding="utf-8") as f:
                data = json.load(f)
            out = dict(DEFAULT_PROFILE)
            out.update({k: v for k, v in data.items() if v})
            return out
        except Exception:  # noqa: BLE001
            pass
    return dict(DEFAULT_PROFILE)


def write_profile_template(path="researcher.json"):
    """Create a blank profile for the user to fill, if none exists."""
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(DEFAULT_PROFILE, f, indent=2)
    return path


def draft(result, profile, channel=None):
    meta = result.get("meta", {})
    target = meta.get("target", "the site")
    host = urlparse(("//" + target) if "//" not in target else target).netloc or target
    worth = [f for f in result["findings"] if f["severity"] not in ("info",)]
    worth.sort(key=lambda f: ["critical", "high", "medium", "low"].index(f["severity"])
               if f["severity"] in ("critical", "high", "medium", "low") else 9)

    to_line = ""
    if channel and channel.get("contacts"):
        to_line = f"To: {channel['contacts'][0]}\n"

    lines = []
    for f in worth:
        _, score_v, _ = cvss_for(f)
        lines.append(f"  - [{f['severity'].capitalize()}] {f['title']}  (CVSS ~{score_v})")
    findings_block = "\n".join(lines) if lines else "  - (no high-severity issues; see the attached report)"

    body = f"""{to_line}Subject: Security disclosure - {len(worth)} issue(s) found on {host}

Hello {host} security team,

My name is {profile['name']}, {profile['title']}. {profile['bio']}

While reviewing {host}, I identified {len(worth)} potential security issue(s) that I would like to report to you
in good faith so they can be fixed:

{findings_block}

I have attached a full report with evidence, severity (CVSS) and remediation steps for each item. I tested only
what appears to be your public surface, used harmless checks, and did not access, change or remove any data.

I am sharing this through coordinated disclosure and am happy to help verify the fixes once they are in place.
If you operate a bug-bounty or recognition program, I would be glad to be considered under its terms - but this
report is given in good faith either way.

Kind regards,
{profile['name']}
{profile['title']}
{profile['email']}{(' | ' + profile['links']) if profile.get('links') else ''}

--
Note to yourself (not part of the email): only send this to a PUBLISHED security contact, or submit through the
company's program instead. Never demand payment. If no channel is published, do not send this.
"""
    return body


def write_draft(path, result, profile, channel=None):
    with open(path, "w", encoding="utf-8") as f:
        f.write(draft(result, profile, channel))

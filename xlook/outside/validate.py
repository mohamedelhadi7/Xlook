"""Validation engine.

A raw active finding is only a *suspicion*: the page answered in a way that
*might* mean a bug. A page can answer that way for innocent reasons too - it
echoes every input, it always contains the word "error", it is just slow. Those
are false positives, and false positives are what get bug-bounty reports
rejected.

This module re-tests every raw finding two ways before Xlook trusts it:

  1. Reproduce - run the exact confirming probe again. A real bug repeats; a
     fluke often does not.
  2. Control   - send a harmless/neutral value and confirm the danger signal is
     ABSENT. If the signal shows up even without the attack, the input did not
     cause it - it is the page's normal behaviour, not a vulnerability.

A finding that reproduces AND whose control is clean becomes "confirmed". One
that will not reproduce becomes "possible". One whose control proves the signal
is input-independent is dropped.

Still detection only: validation re-sends the same inert probes, never exploits.
"""
import random
import string
from urllib.parse import urlparse

from . import webvulns
from .active import (MARKER, XSS_PROBE, XSS_DANGER, SQL_RE,
                     check_reflection, check_open_redirect, _set_param)

CONFIRMED, POSSIBLE, DROP = "confirmed", "possible", "drop"


def _token(n=10):
    return "xl" + "".join(random.choice(string.ascii_lowercase + string.digits) for _ in range(n))


class Profile:
    """What the host does with nonsense input - measured once, used to judge findings."""
    def __init__(self, soft404=False, echoes_input=False, jitter=0.3):
        self.soft404 = soft404              # returns 200 for pages that do not exist
        self.echoes_input = echoes_input    # reflects arbitrary input back in the body
        self.jitter = jitter                # how much normal response time varies (seconds)

    def __repr__(self):
        return f"Profile(soft404={self.soft404}, echoes={self.echoes_input}, jitter={self.jitter:.2f})"


def profile_host(client, base_url, log=None):
    """Learn the host's baseline quirks so the validator can discount them."""
    log = log or (lambda *a: None)
    p = urlparse(base_url)
    origin = f"{p.scheme}://{p.netloc}"

    soft404 = False
    try:
        hits = 0
        for _ in range(2):
            r = client.get(f"{origin}/{_token(16)}/{_token(8)}")
            if r.status == 200 and r.body:
                hits += 1
        soft404 = hits == 2
    except Exception:  # noqa: BLE001
        pass

    echoes = False
    try:
        tok = _token()
        r = client.get(f"{origin}/?{tok}={tok}")
        echoes = bool(r.body and tok in r.body)
    except Exception:  # noqa: BLE001
        pass

    times = []
    for _ in range(3):
        try:
            r = client.get(origin + "/")
            if r.elapsed:
                times.append(r.elapsed)
        except Exception:  # noqa: BLE001
            pass
    jitter = (max(times) - min(times)) if len(times) >= 2 else 0.3

    prof = Profile(soft404, echoes, jitter)
    log(f"      host profile: {prof}")
    return prof


# --------------------------------------------------------------- per-finding confirmers
# Each returns (state, note): state is CONFIRMED / POSSIBLE / DROP.

def confirm_reflection(client, url, name):
    # reproduce: the dangerous characters must come back unescaped again
    again = check_reflection(client, url, name)
    if not again:
        return POSSIBLE, "did not reproduce on retry"
    # control: a plain alphanumeric token must NOT yield any unescaped danger chars
    tok = _token()
    r = client.get(_set_param(url, name, tok))
    if r.body and any(d in r.body for d in XSS_DANGER):
        return DROP, "page shows markup characters even without the probe"
    if r.body and tok not in r.body:
        return POSSIBLE, "control token was not reflected"
    return CONFIRMED, "reproduced; control clean (chars only appear when injected)"


def confirm_open_redirect(client, url, name):
    again = check_open_redirect(client, url, name)
    if not again:
        return POSSIBLE, "did not reproduce on retry"
    # control: a same-site relative value must NOT send the browser off-site
    r = client.get(_set_param(url, name, "/account"), allow_redirect=False)
    loc = r.header("location") or ""
    if MARKER in loc:
        return DROP, "off-site redirect fires regardless of input"
    return CONFIRMED, "reproduced; same-site control stayed on-site"


def confirm_ssti(client, url, name):
    # reproduce with DIFFERENT arithmetic: 8*8 must become 64 (proves evaluation, not a stray '49')
    try:
        r = client.get(_set_param(url, name, "{{8*8}}"))
    except Exception:  # noqa: BLE001
        r = None
    if not r or not r.body or "64" not in r.body:
        return POSSIBLE, "second arithmetic probe (8*8) did not evaluate"
    # control: the literal string must be echoed as-is, not computed
    r2 = client.get(_set_param(url, name, "xl49xl"))
    if r2.body and "xl49xl" not in r2.body and "49" in r2.body:
        return POSSIBLE, "could not separate evaluation from echo"
    return CONFIRMED, "two different calculations evaluated server-side (7*7=49, 8*8=64)"


def _reproduce_webvuln(check_fn, client, url, name):
    try:
        return bool(check_fn(client, url, name))
    except Exception:  # noqa: BLE001
        return False


def confirm_traversal(client, url, name):
    if not _reproduce_webvuln(webvulns.check_path_traversal, client, url, name):
        return POSSIBLE, "did not reproduce on retry"
    # control: a normal filename must NOT return the /etc/passwd signature
    r = client.get(_set_param(url, name, "report.pdf"))
    if r.body and (webvulns.PASSWD_RE.search(r.body) or webvulns.WIN_INI_RE.search(r.body)):
        return DROP, "system-file signature present for a normal filename"
    return CONFIRMED, "reproduced; normal filename returned no system file"


def confirm_sqli(send, technique, base_value):
    """Control-test a SQLi finding using the same carrier the detector used.
    `technique` is the first word of the finding evidence (error/boolean/time)."""
    try:
        if technique.startswith("error"):
            # control: a benign value must NOT produce a database error
            r = send(base_value)
            if r and r.body and SQL_RE.search(r.body):
                return DROP, "database error shows for a normal value (not caused by input)"
            return CONFIRMED, "error appears only with the injection payload"

        if technique.startswith("boolean"):
            # control: the SAME benign value sent twice must return near-identical pages;
            # if the page is non-deterministic, boolean-blind results cannot be trusted
            a, b = send(base_value), send(base_value)
            if not a or not b or not a.body or not b.body:
                return POSSIBLE, "control requests failed"
            from difflib import SequenceMatcher
            if SequenceMatcher(None, a.body, b.body).ratio() < 0.95:
                return POSSIBLE, "page changes on identical input (unreliable for blind SQLi)"
            return CONFIRMED, "page is stable on identical input; TRUE/FALSE split is real"

        # time-based is already double-confirmed by the detector
        return CONFIRMED, "timing reproduced twice by the detector"
    except Exception:  # noqa: BLE001
        return POSSIBLE, "control test could not run"


# --------------------------------------------------------------- applying results

def _apply(finding, state, note):
    finding["validation"] = note
    if state == CONFIRMED:
        finding["confidence"] = "confirmed"
    elif state == POSSIBLE:
        finding["confidence"] = "possible"
        finding["title"] = finding["title"].rstrip(".") + " (unconfirmed)"
    return None if state == DROP else finding


def discount_exposure(finding, profile):
    """A 200-based exposure finding on a soft-404 host is probably noise."""
    if profile and profile.soft404 and finding.get("category") in ("exposed_file", "exposed_panel"):
        finding["confidence"] = "possible"
        finding["validation"] = "host returns 200 for non-existent pages; verify this file really exists"
    return finding

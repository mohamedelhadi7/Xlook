"""Access-control checks and honest leads for the bugs a scanner can't confirm.

A scanner cannot KNOW what each user is allowed to see, so it cannot prove an
IDOR or an access-control bug by itself. What it CAN do:

  auth-bypass candidate : request a page that looks protected (admin, account,
                          dashboard...) WITHOUT any session cookie. If it still
                          returns the protected content, that is a strong lead.
  IDOR candidate        : point out object-reference parameters (id=123, user=…,
                          uuid=…) that are worth testing with two accounts.
  business-logic leads  : list price/quantity/amount parameters. These are NOT
                          detected - they are flagged so you remember to test the
                          rules (negative price, coupon reuse...) by hand.

Everything here is a LEAD to verify, never a confirmed finding. Confirming these
needs a human with (usually) two accounts - which is exactly why they pay well.
"""
import re
from urllib.parse import urlparse

from ..findings import finding

PROTECTED_HINTS = re.compile(r"/(admin|account|settings|profile|dashboard|manage|billing|invoice|orders?|users?|"
                             r"private|internal|api/users?|api/admin)(/|$|\?)", re.I)
LOGGED_IN_WORDS = ("log out", "logout", "sign out", "my account", "dashboard", "welcome back", "settings",
                   "profile", "balance", "invoice")
ID_PARAMS = re.compile(r"^(id|user|users?|uid|user_id|account|account_id|order|order_id|invoice|doc|document|"
                       r"file|object|ref|key|number|no|pid|customer|cust_id|member|profile)$", re.I)
NUMERIC = re.compile(r"^\d+$")
UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
MONEY_PARAMS = re.compile(r"(price|amount|total|cost|qty|quantity|balance|credit|discount|coupon|voucher|"
                          r"points|fee|sum|value|cart)", re.I)


def check_unauth_access(client, inventory):
    """Pages that look protected but load without a session cookie."""
    out, seen = [], set()
    for resp in inventory["pages"]:
        path = urlparse(resp.final_url).path
        if not PROTECTED_HINTS.search(path) or resp.final_url in seen:
            continue
        seen.add(resp.final_url)
        # Xlook sent no cookie during the crawl, so if this already returned 200 with
        # logged-in-looking content, it is reachable unauthenticated.
        if resp.status == 200 and any(w in resp.body.lower() for w in LOGGED_IN_WORDS):
            out.append(finding("medium", "misconfiguration", f"Protected-looking page loads without login: {path}",
                              f"{resp.final_url} looks like an authenticated area but returned private-looking content with "
                              "no session cookie. Verify whether it should require login (broken access control).",
                              "Require authentication and authorization on every sensitive page and API.",
                              resp.final_url, evidence=f"HTTP 200, no auth", confidence="possible"))
    return out


def idor_candidates(inventory):
    """Object-reference parameters worth testing for IDOR (not confirmed)."""
    out = []
    for url, names in inventory["params"].items():
        for name in names:
            if ID_PARAMS.search(name):
                out.append(finding("info", "misconfiguration", f"IDOR candidate: parameter '{name}'",
                                  f"'{name}' at {url} references an object. Test with two accounts: can account A read "
                                  "account B's object by changing this value? Xlook cannot judge this - it needs a human.",
                                  "Check that the server verifies the logged-in user owns the requested object.",
                                  f"{url}?{name}=...", evidence="object-reference parameter", confidence="possible"))
    return out


def business_logic_leads(inventory):
    """Honest: these are NOT detected. Flag money/quantity inputs to test by hand."""
    money = set()
    for url, names in inventory["params"].items():
        for name in names:
            if MONEY_PARAMS.search(name):
                money.add(name)
    for form in inventory.get("forms", []):
        for inp in form["inputs"]:
            if inp.get("name") and MONEY_PARAMS.search(inp["name"]):
                money.add(inp["name"])
    if not money:
        return []
    return [finding("info", "misconfiguration", "Business-logic review leads (manual)",
                   "Xlook found price/quantity/amount inputs: " + ", ".join(sorted(money)) + ". Business-logic bugs "
                   "(negative price, free checkout, coupon reuse, changing someone else's order) cannot be found by any "
                   "scanner - test these by hand.",
                   "Enforce limits and ownership server-side: reject negative/zero amounts, re-check prices and coupons.",
                   "(manual review)", evidence="money/quantity inputs present", confidence="possible")]

"""Technology / framework fingerprinting.

Knowing what a site is built with tells you which bugs to look for (a WordPress
site has different weak spots than a Django or Express one). Xlook guesses from
headers, cookies, and tell-tale strings in the HTML - all from pages it already
fetched, so it costs no extra requests.
"""
import re

# name -> (where, regex). where in {header, cookie, body, generator}
SIGNS = [
    ("WordPress", "body", r'<meta name="generator" content="WordPress|/wp-content/|/wp-includes/'),
    ("Drupal", "body", r'Drupal\.settings|/sites/default/files/|X-Generator.*Drupal'),
    ("Joomla", "body", r'/media/jui/|content="Joomla'),
    ("Django", "cookie", r'\bcsrftoken\b|\bdjango'),
    ("Django", "body", r'csrfmiddlewaretoken'),
    ("Ruby on Rails", "cookie", r'_rails|_session_id'),
    ("Ruby on Rails", "header", r'X-Powered-By.*Phusion|Server.*Passenger'),
    ("Laravel", "cookie", r'laravel_session|XSRF-TOKEN'),
    ("PHP", "header", r'X-Powered-By.*PHP|Set-Cookie.*PHPSESSID'),
    ("ASP.NET", "header", r'X-AspNet|X-Powered-By.*ASP\.NET|Set-Cookie.*ASP\.NET_SessionId'),
    ("Express (Node.js)", "header", r'X-Powered-By.*Express'),
    ("Next.js", "body", r'/_next/static/|__NEXT_DATA__'),
    ("Nuxt.js", "body", r'window\.__NUXT__|/_nuxt/'),
    ("React", "body", r'data-reactroot|/static/js/main\.[a-f0-9]+\.chunk\.js|react\.production\.min\.js'),
    ("Vue.js", "body", r'data-v-[a-f0-9]{8}|vue\.runtime'),
    ("Angular", "body", r'ng-version=|/runtime\.[a-f0-9]+\.js'),
    ("jQuery", "body", r'jquery(?:-|\.)[0-9.]+(?:\.min)?\.js'),
    ("Spring Boot", "header", r'X-Application-Context'),
    ("Flask/Werkzeug", "header", r'Server.*Werkzeug'),
    ("Tomcat", "header", r'Server.*(Apache-Coyote|Tomcat)'),
    ("nginx", "header", r'Server.*nginx'),
    ("Apache httpd", "header", r'Server.*Apache'),
    ("Microsoft IIS", "header", r'Server.*IIS'),
    ("Cloudflare", "header", r'Server.*cloudflare|CF-RAY'),
    ("WooCommerce", "body", r'/plugins/woocommerce/|woocommerce'),
    ("Shopify", "header", r'X-Shopify|Server.*Shopify'),
    ("Magento", "body", r'/static/version\d+/|Mage\.Cookies'),
]


def identify(pages):
    """Return a sorted list of detected technologies across the fetched pages."""
    found = {}
    for resp in pages:
        header_blob = "\n".join(f"{k}: {v}" for k, v in resp.headers.items())
        body = resp.body or ""
        for name, where, rx in SIGNS:
            if name in found:
                continue
            blob = header_blob if where in ("header", "cookie") else body
            if re.search(rx, blob, re.I):
                found[name] = True
    return sorted(found)


def finding_for(techs):
    from ..findings import finding
    if not techs:
        return []
    return [finding("info", "info_leak", "Technologies detected",
                   "Xlook fingerprinted: " + ", ".join(techs) + ". Use this to focus testing (known bugs and default "
                   "paths differ per framework). It is also what an attacker learns first.",
                   "Where possible, do not advertise framework/version details in headers or markup.",
                   "(whole site)", evidence=", ".join(techs[:8]), confidence="confirmed")]

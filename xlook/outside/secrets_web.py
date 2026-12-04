"""Extra secret patterns, focused on what leaks in web front-ends and APIs.

The inside engine (secret-sentry) already covers AWS, GitHub, Slack, Google,
Stripe, Twilio, private keys and JWTs. This adds the many other providers whose
keys get forgotten in JavaScript, HTML, API responses and source maps - the
"forgotten secrets" that pay bounties.

Each entry: (name, label, severity, compiled regex capturing the secret).
"""
import re

# group 1 is the secret (for redaction)
RULES = [
    ("sendgrid", "SendGrid API key", "high", re.compile(r"\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})")),
    ("mailgun", "Mailgun API key", "high", re.compile(r"\b(key-[a-f0-9]{32})\b")),
    ("mailchimp", "Mailchimp API key", "high", re.compile(r"\b([a-f0-9]{32}-us[0-9]{1,2})\b")),
    ("twilio_sid", "Twilio Account SID", "medium", re.compile(r"\b(AC[a-f0-9]{32})\b")),
    ("twilio_auth", "Twilio auth token", "high", re.compile(r"(?i)twilio[_-]?(?:auth[_-]?)?token['\"]?\s*[:=]\s*['\"]([a-f0-9]{32})['\"]")),
    ("telegram_bot", "Telegram bot token", "high", re.compile(r"\b([0-9]{8,10}:AA[A-Za-z0-9_-]{33})\b")),
    ("discord_webhook", "Discord webhook", "medium", re.compile(r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]+/[A-Za-z0-9_-]+)")),
    ("discord_token", "Discord bot token", "high", re.compile(r"\b([MNO][A-Za-z0-9_-]{23}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,38})\b")),
    ("npm_token", "npm access token", "high", re.compile(r"\b(npm_[A-Za-z0-9]{36})\b")),
    ("heroku_api", "Heroku API key (UUID)", "medium", re.compile(r"(?i)heroku[_-]?api[_-]?key['\"]?\s*[:=]\s*['\"]?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})")),
    ("digitalocean", "DigitalOcean token", "high", re.compile(r"\b(dop_v1_[a-f0-9]{64})\b")),
    ("gitlab_pat", "GitLab personal access token", "high", re.compile(r"\b(glpat-[A-Za-z0-9_-]{20})\b")),
    ("square_access", "Square access token", "high", re.compile(r"\b(sq0atp-[A-Za-z0-9_-]{22})\b")),
    ("square_oauth", "Square OAuth secret", "high", re.compile(r"\b(sq0csp-[A-Za-z0-9_-]{43})\b")),
    ("paypal_braintree", "Braintree access token", "high", re.compile(r"\b(access_token\$production\$[a-z0-9]{16}\$[a-f0-9]{32})\b")),
    ("shopify_token", "Shopify access token", "high", re.compile(r"\b(shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32})\b")),
    ("openai", "OpenAI API key", "high", re.compile(r"\b(sk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20})\b")),
    ("anthropic", "Anthropic API key", "high", re.compile(r"\b(sk-ant-[A-Za-z0-9_-]{20,})\b")),
    ("firebase_db", "Firebase database URL", "low", re.compile(r"(https://[a-z0-9-]+\.firebaseio\.com)")),
    ("google_oauth", "Google OAuth client secret", "high", re.compile(r"\b(GOCSPX-[A-Za-z0-9_-]{28})\b")),
    ("facebook_token", "Facebook access token", "medium", re.compile(r"\b(EAACEdEose0cBA[A-Za-z0-9]+)\b")),
    ("azure_storage", "Azure storage key", "high", re.compile(r"(?i)AccountKey=([A-Za-z0-9+/=]{88})")),
    ("jdbc_password", "Database URL with password", "high", re.compile(r"\b((?:jdbc:)?(?:mysql|postgresql|mongodb(?:\+srv)?|redis)://[^:\s'\"]+:[^@\s'\"]+@[^/\s'\"]+)")),
    ("basic_auth_url", "URL with embedded credentials", "medium", re.compile(r"\b(https?://[A-Za-z0-9._%-]+:[^@\s'\"/]{3,}@[A-Za-z0-9.-]+)")),
]

PLACEHOLDER = re.compile(r"(?i)example|xxxx|changeme|your[_-]?|placeholder|redacted|sample|dummy|<[^>]+>|\.\.\.|test[_-]?key")


def find(text):
    """Return [(name, label, severity, secret)] found in `text`."""
    out, seen = [], set()
    for name, label, sev, rx in RULES:
        for m in rx.finditer(text or ""):
            secret = m.group(1)
            if secret in seen or PLACEHOLDER.search(secret):
                continue
            seen.add(secret)
            out.append((name, label, sev, secret))
    return out

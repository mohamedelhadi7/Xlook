"""Configuration mistakes that expose a website's database or internals.

These look at file *names* (a database dump, a committed .env file) and at
settings inside files (a database URL with its password, DEBUG = True).
"""
import re

PLACEHOLDER = re.compile(r"^(?:\$\{?\w+\}?|<[^>]+>|\*+|x+|password|pass|changeme|change_me|example|secret|"
                         r"your[_-]?password|\{\{.*\}\}|%\(.*\)s)$", re.I)

DB_URL = re.compile(r"\b((?:mysql|mariadb|postgres(?:ql)?|mongodb(?:\+srv)?|redis|rediss|mssql|sqlserver|oracle|amqp)"
                    r"(?:\+\w+)?://)([^:@/\s'\"]+):([^@/\s'\"]+)@([^/\s'\"]+)", re.I)
PASSWORD_SETTING = re.compile(r"(?i)\b(DB_PASS(?:WORD)?|DATABASE_PASSWORD|MYSQL_(?:ROOT_)?PASSWORD|POSTGRES_PASSWORD|"
                              r"MONGO_INITDB_ROOT_PASSWORD|REDIS_PASSWORD|spring\.datasource\.password)\s*[=:]\s*['\"]?([^'\"\s#]*)")
# mysqli_connect('host', 'user', 'PASSWORD', ...) / new PDO($dsn, 'user', 'PASSWORD') / mysql.createConnection({password: '...'})
CONNECT_CALL = re.compile(r"""(?:mysqli_connect|mysql_connect|new\s+mysqli|pg_connect|new\s+PDO)\s*\(\s*['"][^'"]*['"]\s*,\s*"""
                          r"""['"][^'"]*['"]\s*,\s*['"]([^'"]+)['"]""", re.I)
OBJECT_PASSWORD = re.compile(r"""(?i)\b(?:password|passwd|pwd)\s*:\s*['"]([^'"]{4,})['"]""")
LINE_RULES = [
    ("debug_mode", "high", re.compile(r"\bapp\.run\s*\(.*debug\s*=\s*True"),
     "Flask app runs with debug=True",
     "The Werkzeug debugger lets anyone who reaches an error page run Python code on the server.",
     "Remove debug=True; use an environment variable that is off in production."),
    ("debug_mode", "medium", re.compile(r"^\s*DEBUG\s*=\s*True\b"),
     "Django/Flask setting DEBUG = True",
     "Error pages show source code, settings and database queries to every visitor.",
     "Set DEBUG = False in production and read it from the environment."),
    ("debug_mode", "low", re.compile(r"(?i)^\s*display_errors\s*=\s*On\b"),
     "PHP display_errors = On", "Database errors and file paths are shown to visitors, which helps SQL injection.",
     "Set display_errors = Off and log_errors = On in production."),
    ("secret", "high", re.compile(r"""^\s*SECRET_KEY\s*=\s*['"](?!django-insecure-)[^'"]{12,}['"]"""),
     "Framework SECRET_KEY written in the code",
     "Anyone with this key can forge session cookies (log in as any user) and, in Django/Flask, sometimes run code.",
     "Load it from an environment variable and generate a new key."),
    ("secret", "medium", re.compile(r"""^\s*SECRET_KEY\s*=\s*['"]django-insecure-"""),
     "Django's default insecure SECRET_KEY", "The development key was left in the settings.",
     "Generate a new key and load it from the environment."),
    ("misconfiguration", "low", re.compile(r"""(?i)Access-Control-Allow-Origin['"]?\s*[,:=]\s*['"]\*"""),
     "CORS allows every website (*)", "Any site can read this API's responses from a visitor's browser.",
     "List the exact origins that may call the API."),
    ("misconfiguration", "medium", re.compile(r"(?i)\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)"),
     "TLS certificate checking is disabled", "Connections (often to the database or an API) can be intercepted.",
     "Keep certificate verification on; add the CA certificate instead of disabling checks."),
]
SENSITIVE_FILES = [
    (re.compile(r"(^|/)\.env(\.(local|prod|production|dev|development|staging))?$"), "sensitive_file", "high",
     "Environment file (.env) is part of the project",
     "'.env' files hold database passwords and API keys. If committed or deployed in the web folder, anyone can read them.",
     "Remove it from the repository (add .env to .gitignore), rotate the secrets inside, keep a .env.example without values."),
    (re.compile(r"\.(sql|sql\.gz|dump|bak)$", re.I), "sensitive_file", "high",
     "Database dump or backup file in the project",
     "A dump contains the whole database: user accounts, password hashes, personal data.",
     "Delete it from the project and from git history; store backups outside the web root."),
    (re.compile(r"\.(sqlite3?|db)$", re.I), "sensitive_file", "medium",
     "Database file in the project", "The actual database file (with its data) is shipped with the code.",
     "Keep database files out of the repository and outside the web folder."),
    (re.compile(r"(^|/)(id_rsa|id_ed25519|id_ecdsa)$|\.(pem|key|p12|pfx|jks)$", re.I), "sensitive_file", "high",
     "Private key or keystore file in the project", "Private keys allow impersonating the server or logging in to other machines.",
     "Remove the file, revoke/replace the key, and keep keys in a secret manager."),
    (re.compile(r"(^|/)(wp-config\.php\.(bak|old|save|orig)|config\.php\.(bak|old)|web\.config\.bak)$", re.I),
     "sensitive_file", "high", "Backup of a configuration file",
     "Backup copies are served as plain text by web servers, exposing database passwords.", "Delete backup copies."),
    (re.compile(r"(^|/)phpinfo\.php$|(^|/)info\.php$", re.I), "misconfiguration", "medium", "phpinfo() page in the project",
     "phpinfo() shows server paths, versions and environment variables (sometimes passwords) to anyone.", "Delete the file."),
]


def redact(value):
    return value[:2] + "***" if len(value) > 2 else "***"


def scan_text(text, template=False):
    """[(line, category, severity, title, why, fix, evidence)] for config problems inside one file.
    template=True for .env.example-style files, whose job is to have empty values."""
    out = []
    for no, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000:
            continue
        m = CONNECT_CALL.search(line) or OBJECT_PASSWORD.search(line)
        if m and not PLACEHOLDER.match(m.group(1)) and not template:
            out.append((no, "db_credentials", "high", "Database password written in the connection code",
                        "The password is passed to the database connection as plain text in the source code.",
                        "Read it from an environment variable (getenv / process.env) and change the password.",
                        line.strip()[:60].replace(m.group(1), redact(m.group(1)))))
        for m in DB_URL.finditer(line):
            scheme, user, pw, host = m.groups()
            if not PLACEHOLDER.match(pw):
                out.append((no, "db_credentials", "high", f"Database connection string with password ({scheme.rstrip(':/')})",
                            "The database address, user name and password are written in the code. Anyone who sees the code "
                            "or the deployed file can connect to the database.",
                            "Move the URL to an environment variable / secret manager and change the database password.",
                            f"{scheme}{user}:{redact(pw)}@{host}"))
        m = PASSWORD_SETTING.search(line)
        if m:
            name, val = m.group(1), m.group(2)
            if val == "" and template:
                pass
            elif val == "" and "=" in line and not line.rstrip().endswith(("${", "(")):
                out.append((no, "db_credentials", "medium", f"Empty database password ({name})",
                            "The database account has no password: anything that can reach the database port can log in.",
                            "Set a strong password and do not expose the database port.", line.strip()[:80]))
            elif val and not PLACEHOLDER.match(val) and not val.startswith(("$", "%", "{", "<", "os.", "process.")):
                out.append((no, "db_credentials", "high", f"Database password written in configuration ({name})",
                            "The database password is stored in plain text in the project.",
                            "Load it from the environment or a secret manager, and change it.", f"{name}={redact(val)}"))
        for cat, sev, rx, title, why, fix in LINE_RULES:
            if rx.search(line):
                ev = line.strip()
                if cat == "secret":  # never print a secret in full
                    ev = re.sub(r"""(['"])([^'"]{4})[^'"]*(['"])""", r"\1\2***\3", ev)
                out.append((no, cat, sev, title, why, fix, ev))
    return out


def scan_name(rel_path):
    """Problems revealed by the file name alone."""
    p = rel_path.replace("\\", "/")
    if p.endswith((".example", ".sample", ".template", ".dist")):
        return []
    return [(None, cat, sev, title, why, fix, p) for rx, cat, sev, title, why, fix in SENSITIVE_FILES if rx.search(p)]

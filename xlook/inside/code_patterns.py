"""Line-based rules for web code in PHP, JavaScript/TypeScript, Java and Python.

Python files also get the deeper AST analysis from sqli-guard (code_python.py).
These rules catch the most common dangerous patterns in the other languages a
website is written in. They read the code only; nothing is executed.

Each rule: (languages, category, severity, regex, title, why, fix)
"""
import re

SQL = r"(?:SELECT|INSERT|UPDATE|DELETE|REPLACE|UNION)\b"
PHP_INPUT = r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER\[['\"]HTTP_)"
JS_INPUT = r"\breq(?:uest)?\.(?:query|body|params|cookies|headers)\b"

EXT = {".php": "php", ".phtml": "php", ".js": "js", ".jsx": "js", ".ts": "js", ".tsx": "js", ".mjs": "js",
       ".cjs": "js", ".java": "java", ".py": "py"}

PARAM_FIX = "Use a parameterized query (prepared statement) so user input is never part of the SQL text."
RULES = [
    # ---------------- SQL injection
    ({"php"}, "sql_injection", "high",
     r"(?:mysqli_query|mysql_query|pg_query|sqlite_query|->query|->exec|->prepare)\s*\(.*(?:" + PHP_INPUT + r"|['\"]\s*\.\s*\$\w|\{\$\w|\"[^\"]*\$\w)",
     "SQL query built from variables (PHP)",
     "The SQL text is assembled from variables. If any of them comes from the user, an attacker can change the query "
     "and read or modify the whole database.",
     "Use PDO or mysqli prepared statements: $stmt = $pdo->prepare('... WHERE id = ?'); $stmt->execute([$id]);"),
    ({"php"}, "sql_injection", "high",
     r"\$\w+\s*=\s*['\"]\s*" + SQL + r"[^;]*(?:" + PHP_INPUT + r"|['\"]\s*\.\s*\$\w|\{\$\w)",
     "SQL text assembled with user input (PHP)",
     "A SQL statement is stored in a variable after mixing in request data. It will most likely be executed later.",
     PARAM_FIX),
    ({"js"}, "sql_injection", "high",
     r"\.(?:query|execute|raw|run|all|get|exec)\s*\(\s*`[^`]*" + SQL + r"[^`]*\$\{",
     "SQL query built with a template string (JavaScript)",
     "Variables are inserted into the SQL text with ${...}. If one comes from the request, the database can be manipulated.",
     "Use placeholders: db.query('SELECT * FROM users WHERE id = ?', [id]) (or $1 for PostgreSQL)."),
    ({"js"}, "sql_injection", "high",
     r"\.(?:query|execute|raw|run|all|get|exec)\s*\(\s*(?:'\s*" + SQL + r"[^']*'|\"\s*" + SQL + r"[^\"]*\")\s*\+",
     "SQL query built with string concatenation (JavaScript)",
     "The SQL text is concatenated with a variable ('...' + id).", "Use placeholders instead of + concatenation."),
    ({"js", "java", "php"}, "sql_injection", "high",
     r"['\"`]\s*" + SQL + r"[^'\"`]*['\"`]\s*\+\s*(?:" + JS_INPUT + r"|request\.getParameter)",
     "Request data concatenated into SQL",
     "Data from the HTTP request is glued directly into SQL text.", PARAM_FIX),
    ({"java"}, "sql_injection", "high",
     r"(?:executeQuery|executeUpdate|execute|addBatch|createQuery|createNativeQuery|prepareStatement)\s*\(\s*\"\s*" + SQL + r"[^\"]*\"\s*\+",
     "SQL query built with string concatenation (Java)",
     "The query text is concatenated with a variable; even prepareStatement() is unsafe if the SQL itself is concatenated.",
     "Use PreparedStatement with ? placeholders and setString()/setInt()."),
    # ---------------- command / code injection
    ({"php"}, "command_injection", "critical",
     r"\b(?:system|exec|shell_exec|passthru|popen|proc_open)\s*\(.*" + PHP_INPUT,
     "Shell command built from user input (PHP)",
     "Request data reaches a shell command: an attacker can run any command on the server.",
     "Avoid the shell; if unavoidable, use escapeshellarg() on every argument and an allow-list of values."),
    ({"php"}, "code_injection", "critical", r"\b(?:eval|assert|create_function)\s*\(.*" + PHP_INPUT,
     "eval() on user input (PHP)", "The server executes PHP code sent by the visitor.", "Never eval() request data."),
    ({"php"}, "file_inclusion", "high", r"\b(?:include|include_once|require|require_once)\s*\(?\s*.*" + PHP_INPUT,
     "File included from a user-controlled path (PHP)",
     "Local/remote file inclusion: attackers can read server files (e.g. ../../etc/passwd) or run their own code.",
     "Map allowed page names to fixed file names (allow-list); never include a path from the request."),
    ({"js"}, "command_injection", "critical",
     r"\b(?:exec|execSync|spawn|spawnSync)\s*\(.*" + JS_INPUT,
     "Shell command built from request data (Node.js)",
     "Request data reaches child_process: an attacker can run commands on the server.",
     "Use execFile/spawn with an argument array and validate input against an allow-list."),
    ({"js"}, "code_injection", "critical", r"\b(?:eval|Function|vm\.runIn\w+)\s*\(.*" + JS_INPUT,
     "eval() on request data (Node.js)", "The server runs JavaScript code sent by the visitor.", "Never evaluate request data."),
    ({"py"}, "template_injection", "high", r"render_template_string\s*\(.*(?:request\.|f['\"]|\.format\(|%|['\"]\s*\+|\+\s*\w)",
     "Template built from user input (Flask SSTI)",
     "render_template_string() with user data lets attackers run code through the template engine (Jinja2).",
     "Use render_template() with a fixed template file and pass data as variables."),
    # ---------------- cross-site scripting (output of input without escaping)
    ({"php"}, "xss", "medium", r"\b(?:echo|print)\b(?!.*htmlspecialchars|.*htmlentities).*" + PHP_INPUT,
     "User input printed into the page without escaping (PHP)",
     "Reflected XSS: a link can make the page run the attacker's JavaScript in the victim's browser (session theft).",
     "Wrap output in htmlspecialchars($value, ENT_QUOTES, 'UTF-8')."),
    ({"js"}, "xss", "medium", r"\bres\.(?:send|write|end)\s*\(.*" + JS_INPUT,
     "Request data sent back in the response unescaped (Express)",
     "Reflected XSS if the response is HTML.", "Escape output or use a template engine with auto-escaping."),
    ({"js"}, "xss", "low", r"\.innerHTML\s*=(?!\s*['\"`][^'\"`$]*['\"`]\s*;)",
     "innerHTML assigned from a variable (browser JavaScript)",
     "If the value contains user data, it is parsed as HTML and can run scripts (DOM XSS).",
     "Use textContent, or sanitise with a library such as DOMPurify."),
    # ---------------- weak hashing in other languages
    ({"php"}, "weak_hash", "medium", r"\b(?:md5|sha1)\s*\(\s*\$\w*pass",
     "Password hashed with MD5/SHA-1 (PHP)", "Fast hashes are cracked by the billion per second on a GPU.",
     "Use password_hash($password, PASSWORD_DEFAULT) and password_verify()."),
    ({"js"}, "weak_hash", "medium", r"createHash\(\s*['\"](?:md5|sha1)['\"]\s*\).*pass",
     "Password hashed with MD5/SHA-1 (Node.js)", "Fast hashes are easy to crack.", "Use bcrypt or argon2."),
]
COMPILED = [(langs, cat, sev, re.compile(rx, re.I), t, w, f) for langs, cat, sev, rx, t, w, f in RULES]


def scan_text(text, lang):
    """Return [(line_no, category, severity, title, why, fix, snippet)] for one file."""
    out = []
    for no, line in enumerate(text.splitlines(), 1):
        if len(line) > 2000 or line.lstrip().startswith(("//", "#", "*", "/*")):
            continue
        for langs, cat, sev, rx, title, why, fix in COMPILED:
            if lang in langs and rx.search(line):
                out.append((no, cat, sev, title, why, fix, line.strip()))
                break  # one finding per line is enough
    return out

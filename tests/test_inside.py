"""Xlook inside-mode tests.  Run:  python -m unittest discover tests -v"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

from xlook import cli, report
from xlook.findings import score
from xlook.inside import code_patterns, config, scan_project
from xlook.lab import shop_source

HAS_GIT = shutil.which("git") is not None


def titles(result):
    return " | ".join(f"{f['title']} @ {f['where']}:{f['line']}" for f in result["findings"])


class ShopTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.vuln = shop_source.build(tempfile.mkdtemp(), with_git_history=HAS_GIT)
        cls.fixed = shop_source.build(tempfile.mkdtemp(), fixed=True)
        cls.result = scan_project(cls.vuln, history=HAS_GIT)

    def test_every_planted_mistake_is_found(self):
        t = titles(self.result)
        expected = [
            ("SQL query built from variables (PHP)", "public/product.php:4"),
            ("SQL text assembled with user input (PHP)", "public/product.php:5"),
            ("User input printed into the page without escaping (PHP)", "public/product.php:6"),
            ("File included from a user-controlled path (PHP)", "public/product.php:7"),
            ("Shell command built from user input (PHP)", "public/admin/tools.php:3"),
            ("Password hashed with MD5/SHA-1 (PHP)", "public/admin/tools.php:4"),
            ("Database password written in the connection code", "public/db.php:2"),
            ("SQL query built with a template string (JavaScript)", "api/server.js:5"),
            ("Shell command built from request data (Node.js)", "api/server.js:8"),
            ("Request data sent back in the response unescaped (Express)", "api/server.js:10"),
            ("Database connection string with password (postgres)", "api/config.js:2"),
            ("Stripe LIVE payment key written in the code", "api/config.js:3"),
            ("SQL query built with string concatenation (Java)", "backend/src/OrderDao.java:3"),
            ("Framework SECRET_KEY written in the code", "reports/app.py:4"),
            ("SQL query built from variables (Python)", "reports/app.py:10"),
            ("Template built from user input (Flask SSTI)", "reports/app.py:11"),
            ("Shell command built from variables (Python)", "reports/app.py:14"),
            ("Password hashed with MD5/SHA-1 (Python)", "reports/app.py:17"),
            ("Untrusted data deserialized (Python)", "reports/app.py:20"),
            ("Flask app runs with debug=True", "reports/app.py:23"),
            ("Environment file (.env) is part of the project", "deploy/.env:None"),
            ("Database password written in configuration (DB_PASSWORD)", "deploy/.env:2"),
            ("AWS access key written in the code", "deploy/.env:3"),
            ("PHP display_errors = On", "deploy/php.ini:1"),
            ("Database dump or backup file in the project", "backups/shop_2026-11-01.sql:None"),
        ]
        for title, where in expected:
            self.assertIn(f"{title} @ {where}", t)

    @unittest.skipUnless(HAS_GIT, "git not installed")
    def test_secret_deleted_but_still_in_history(self):
        hist = [f for f in self.result["findings"] if f["category"] == "secret_history"]
        self.assertEqual([f["title"] for f in hist], ["GitHub token found in git history"])  # no duplicates of live secrets
        self.assertIn("deploy_token.txt", hist[0]["where"])

    def test_fixed_shop_has_no_false_alarms(self):
        self.assertEqual(scan_project(self.fixed)["findings"], [])

    def test_secrets_are_never_printed_in_full(self):
        dump = json.dumps(self.result["findings"])
        for secret in (shop_source.AWS, shop_source.STRIPE, shop_source.GITHUB, shop_source.DB_PW, "k8Hq2Lw9Zr4Tx7Vb1Nm3"):
            self.assertNotIn(secret, dump)

    def test_grade_and_report(self):
        self.assertEqual(score(self.result["findings"])[1], "F")
        out = tempfile.mkdtemp()
        with mock.patch("builtins.print"):
            self.assertEqual(cli.main(["inside", self.vuln, "-o", out]), 1)
        with open(os.path.join(out, "report.html"), encoding="utf-8") as f:
            html = f.read()
        self.assertIn("Fix these first", html)
        self.assertIn("https://cwe.mitre.org/data/definitions/89.html", html)
        with mock.patch("builtins.print"):
            self.assertEqual(cli.main(["inside", self.fixed, "-o", out]), 0)


class RuleTests(unittest.TestCase):
    """Small positive / negative examples for individual rules."""
    CASES = [
        ("php", '$r = $pdo->query("SELECT * FROM t WHERE id = $id");', "sql_injection"),
        ("php", "$stmt = $pdo->prepare('SELECT * FROM t WHERE id = ?');", None),
        ("php", "echo htmlspecialchars($_GET['q']);", None),
        ("js", "connection.query('SELECT * FROM users WHERE name = \"' + name + '\"')", "sql_injection"),
        ("js", "pool.query('SELECT * FROM users WHERE id = $1', [id])", None),
        ("js", "el.innerHTML = userComment;", "xss"),
        ("js", "el.innerHTML = '<b>static</b>';", None),
        ("java", 'ps = conn.prepareStatement("SELECT * FROM t WHERE id = ?");', None),
        ("java", 'em.createQuery("SELECT u FROM User u WHERE u.name = \'" + name + "\'");', "sql_injection"),
        ("php", "// mysqli_query($c, \"SELECT * FROM t WHERE id=\" . $_GET['id']);", None),  # comment
    ]

    def test_rules(self):
        for lang, line, expected in self.CASES:
            got = [c for _n, c, *_ in code_patterns.scan_text(line, lang)]
            self.assertEqual(got[:1], [expected] if expected else [], f"{lang}: {line}")

    def test_config_rules(self):
        cats = lambda text, tpl=False: [c for _n, c, *_ in config.scan_text(text, tpl)]
        self.assertEqual(cats("DATABASE_URL=mysql://root:Zq81!kd@10.0.0.5/shop"), ["db_credentials"])
        self.assertEqual(cats("DATABASE_URL=postgres://user:${DB_PASSWORD}@db/app"), [])
        self.assertEqual(cats("DB_PASSWORD="), ["db_credentials"])           # empty password in real config
        self.assertEqual(cats("DB_PASSWORD=", tpl=True), [])                 # but fine in .env.example
        self.assertEqual(cats("DEBUG = True"), ["debug_mode"])
        self.assertEqual(cats("requests.get(url, verify=False)"), ["misconfiguration"])
        self.assertEqual([c for _n, c, *_ in config.scan_name("deploy/.env")], ["sensitive_file"])
        self.assertEqual(config.scan_name("deploy/.env.example"), [])
        self.assertEqual([c for _n, c, *_ in config.scan_name("db/backup.sql")], ["sensitive_file"])


class RealWorldTests(unittest.TestCase):
    def test_test_code_is_softened_not_hidden(self):
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "tests"))
        with open(os.path.join(root, "tests", "test_db.py"), "w") as f:
            f.write("def test(c, name):\n    c.execute(\"SELECT * FROM t WHERE n = '%s'\" % name)\n")
        r = scan_project(root)
        self.assertEqual(len(r["findings"]), 1)
        self.assertEqual((r["findings"][0]["severity"], r["findings"][0]["confidence"]), ("low", "test/sample code"))
        self.assertEqual(score(r["findings"])[1], "A")                      # listed, but not counted in the grade
        self.assertEqual(scan_project(root, strict=True)["findings"][0]["severity"], "high")

    def test_skips_dependencies_and_binary_files(self):
        root = tempfile.mkdtemp()
        os.makedirs(os.path.join(root, "node_modules", "lib"))
        with open(os.path.join(root, "node_modules", "lib", "x.js"), "w") as f:
            f.write("db.query(`SELECT * FROM t WHERE a = ${req.query.a}`)\n")
        with open(os.path.join(root, "logo.png"), "wb") as f:
            f.write(b"\x89PNG\x00\x00AKIA" + b"A" * 16)
        self.assertEqual(scan_project(root)["findings"], [])

    def test_report_escapes_code(self):
        root = tempfile.mkdtemp()
        with open(os.path.join(root, "x.php"), "w") as f:
            f.write("<?php echo '<script>alert(1)</script>' . $_GET['a']; ?>\n")
        r = scan_project(root)
        path = os.path.join(tempfile.mkdtemp(), "r.html")
        report.write_html(path, r)
        with open(path, encoding="utf-8") as f:
            self.assertNotIn("<script>alert(1)", f.read())


if __name__ == "__main__":
    unittest.main()

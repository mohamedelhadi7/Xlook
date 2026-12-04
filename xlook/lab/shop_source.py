"""Practice project for inside mode: the source code of a small fake shop,
with deliberate mistakes in several languages, plus a fixed twin with none.

    python -m xlook inside --demo

Fake secrets are assembled at run time from pieces, so no key-shaped string is
stored in this repository (GitHub push protection would rightly block it).
"""
import os
import subprocess

# Pieces of FAKE credentials (not valid anywhere)
AWS = "AKIA" + "Z7Q2" + "M4XK" + "P9RT" + "2LWD"
STRIPE = "sk_" + "live_" + "4eC39HqLyjWDarjtT1zdp7dc" + "X9"
GITHUB = "ghp_" + "R8mWq2Lx" + "9TzKc4Vb" + "N7pJs1Hd" + "Y6fGa3Ue" + "5wQ0"
DB_PW = "Sh0p" + "Adm1n" + "2026!"

VULNERABLE = {
    "public/product.php": """<?php
require 'db.php';
$id = $_GET['id'];
$result = mysqli_query($conn, "SELECT * FROM products WHERE id = " . $id);
$q = "SELECT * FROM reviews WHERE product = '" . $_GET['name'] . "'";
echo "<h1>Results for " . $_GET['search'] . "</h1>";
include($_GET['page'] . '.php');
?>
""",
    "public/admin/tools.php": """<?php
$host = $_POST['host'];
system("ping -c 1 " . $_POST['host']);
if (md5($password) == $row['password']) { login(); }
?>
""",
    "public/db.php": f"""<?php
$conn = mysqli_connect('localhost', 'shop', '{DB_PW}', 'shop');
?>
""",
    "api/server.js": """const express = require('express');
const { exec } = require('child_process');
const app = express();
app.get('/orders', (req, res) => {
  db.query(`SELECT * FROM orders WHERE user = '${req.query.user}'`, (e, rows) => res.json(rows));
});
app.get('/convert', (req, res) => {
  exec('convert ' + req.query.file + ' out.png');
});
app.get('/hello', (req, res) => res.send('Hello ' + req.query.name));
""",
    "api/config.js": f"""module.exports = {{
  databaseUrl: 'postgres://shop_admin:{DB_PW}@db.internal:5432/shop',
  stripeKey: '{STRIPE}',
}};
""",
    "backend/src/OrderDao.java": """class OrderDao {
  List<Order> find(String customer) throws SQLException {
    ResultSet rs = stmt.executeQuery("SELECT * FROM orders WHERE customer = '" + customer + "'");
    return map(rs);
  }
}
""",
    "reports/app.py": """import hashlib, os, pickle, sqlite3
from flask import Flask, request, render_template_string
app = Flask(__name__)
SECRET_KEY = "k8Hq2Lw9Zr4Tx7Vb1Nm3"

@app.route("/report")
def report():
    name = request.args.get("name")
    conn = sqlite3.connect("shop.db")
    rows = conn.execute("SELECT * FROM sales WHERE region = '%s'" % name).fetchall()
    return render_template_string("<h1>Report for " + name + "</h1>")

def export(fmt):
    os.system("tar czf export.tgz " + fmt)

def check(password):
    return hashlib.md5(password.encode()).hexdigest()

def load(blob):
    return pickle.loads(blob)

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
""",
    "deploy/.env": f"""DB_HOST=db.internal
DB_PASSWORD={DB_PW}
AWS_ACCESS_KEY_ID={AWS}
""",
    "deploy/php.ini": "display_errors = On\n",
    "backups/shop_2026-11-01.sql": "INSERT INTO users (email, password) VALUES ('a@shop.test', '5f4dcc3b5aa765d61d8327deb882cf99');\n",
}

FIXED = {
    "public/product.php": """<?php
require 'db.php';
$stmt = $pdo->prepare('SELECT * FROM products WHERE id = ?');
$stmt->execute([$_GET['id']]);
echo '<h1>Results for ' . htmlspecialchars($_GET['search'], ENT_QUOTES, 'UTF-8') . '</h1>';
$pages = ['home' => 'home.php', 'cart' => 'cart.php'];
include $pages[$page] ?? 'home.php';
?>
""",
    "public/db.php": """<?php
$pdo = new PDO(getenv('DB_DSN'), getenv('DB_USER'), getenv('DB_PASSWORD'));
?>
""",
    "api/server.js": """const express = require('express');
const app = express();
app.get('/orders', (req, res) => {
  db.query('SELECT * FROM orders WHERE user = $1', [req.query.user], (e, rows) => res.json(rows));
});
""",
    "api/config.js": """module.exports = {
  databaseUrl: process.env.DATABASE_URL,
  stripeKey: process.env.STRIPE_KEY,
};
""",
    "backend/src/OrderDao.java": """class OrderDao {
  List<Order> find(String customer) throws SQLException {
    PreparedStatement ps = conn.prepareStatement("SELECT * FROM orders WHERE customer = ?");
    ps.setString(1, customer);
    return map(ps.executeQuery());
  }
}
""",
    "reports/app.py": """import os, sqlite3
from flask import Flask, request, render_template
app = Flask(__name__)
app.config["SECRET_KEY"] = os.environ["SECRET_KEY"]

@app.route("/report")
def report():
    name = request.args.get("name")
    conn = sqlite3.connect(os.environ["DB_PATH"])
    rows = conn.execute("SELECT * FROM sales WHERE region = ?", (name,)).fetchall()
    return render_template("report.html", name=name, rows=rows)

if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=os.environ.get("FLASK_DEBUG") == "1")
""",
    "deploy/.env.example": "DB_HOST=\nDB_PASSWORD=\nAWS_ACCESS_KEY_ID=\n",
    "deploy/php.ini": "display_errors = Off\nlog_errors = On\n",
}


def build(folder, fixed=False, with_git_history=False):
    """Write the practice project into `folder`. With with_git_history=True (and git
    installed), the GitHub token is committed then deleted, to test history scanning."""
    files = FIXED if fixed else VULNERABLE
    for rel, content in files.items():
        path = os.path.join(folder, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
    if with_git_history:
        def git(*args):
            return subprocess.run(["git", *args], cwd=folder, capture_output=True, text=True)
        git("init", "-q")
        git("config", "user.email", "lab@example.invalid")
        git("config", "user.name", "lab")
        git("config", "commit.gpgsign", "false")
        tok = os.path.join(folder, "api", "deploy_token.txt")
        with open(tok, "w") as f:
            f.write(f"token = {GITHUB}\n")
        git("add", "-A")
        git("commit", "-q", "-m", "add deploy token")
        os.remove(tok)
        git("add", "-A")
        git("commit", "-q", "-m", "remove token (but it stays in history)")
    return folder

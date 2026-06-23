"""
VULNERABLE FLASK APPLICATION - FOR SECURITY REVIEW PURPOSES ONLY
================================================================
⚠️  WARNING: This file is INTENTIONALLY insecure.
    Do NOT deploy in production. For educational/auditing use only.
================================================================

Application: Simple User Management Web App
Language: Python 3
Framework: Flask
"""

from flask import Flask, request, render_template_string, session, redirect, jsonify
import sqlite3
import hashlib
import os
import subprocess
import logging

app = Flask(__name__)

# VULNERABILITY #3: Hardcoded Secret Key
app.secret_key = "supersecretkey123"

# VULNERABILITY #9: Logging sensitive data
logging.basicConfig(level=logging.DEBUG, filename="app.log")
logger = logging.getLogger(__name__)

# VULNERABILITY #3: Hardcoded credentials
DB_PASSWORD = "admin123"
ADMIN_USERNAME = "admin"
ADMIN_PASSWORD = "password"

DATABASE = "users.db"


def get_db():
    conn = sqlite3.connect(DATABASE)
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            password TEXT NOT NULL,
            email TEXT,
            role TEXT DEFAULT 'user'
        )
    """)
    # Insert sample data
    try:
        conn.execute(
            "INSERT INTO users (username, password, email, role) VALUES (?, ?, ?, ?)",
            ("admin", hashlib.md5("password".encode()).hexdigest(), "admin@example.com", "admin")
        )
        conn.execute(
            "INSERT INTO users (username, password, email, role) VALUES (?, ?, ?, ?)",
            ("alice", hashlib.md5("alice123".encode()).hexdigest(), "alice@example.com", "user")
        )
        conn.commit()
    except Exception:
        pass
    conn.close()


# ─── ROUTE: Home ────────────────────────────────────────────────────────────

@app.route("/")
def index():
    return """
    <h1>User Management System</h1>
    <a href="/login">Login</a> | 
    <a href="/register">Register</a> | 
    <a href="/search">Search Users</a>
    """


# ─── ROUTE: Login ───────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")

        # VULNERABILITY #9: Logging credentials in plaintext
        logger.debug(f"Login attempt: username={username}, password={password}")

        # VULNERABILITY #5: MD5 used for password hashing (weak, broken)
        hashed = hashlib.md5(password.encode()).hexdigest()

        conn = get_db()
        # VULNERABILITY #1: SQL Injection — user input directly interpolated
        query = f"SELECT * FROM users WHERE username = '{username}' AND password = '{hashed}'"
        logger.debug(f"Executing query: {query}")
        cursor = conn.execute(query)
        user = cursor.fetchone()
        conn.close()

        if user:
            session["user_id"] = user[0]
            session["username"] = user[1]
            session["role"] = user[4]
            return redirect("/dashboard")
        else:
            return "Invalid credentials", 401

    # VULNERABILITY #2: XSS — error message reflected without sanitization
    error = request.args.get("error", "")
    return f"""
    <h2>Login</h2>
    <p style='color:red'>{error}</p>
    <form method='POST'>
        Username: <input name='username'><br>
        Password: <input name='password' type='password'><br>
        <button type='submit'>Login</button>
    </form>
    """


# ─── ROUTE: Register ────────────────────────────────────────────────────────

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username")
        password = request.form.get("password")
        email = request.form.get("email")

        # VULNERABILITY #5: MD5 password hashing
        hashed = hashlib.md5(password.encode()).hexdigest()

        conn = get_db()
        # VULNERABILITY #1: SQL Injection in INSERT
        query = f"INSERT INTO users (username, password, email) VALUES ('{username}', '{hashed}', '{email}')"
        conn.execute(query)
        conn.commit()
        conn.close()
        return redirect("/login")

    return """
    <h2>Register</h2>
    <form method='POST'>
        Username: <input name='username'><br>
        Password: <input name='password' type='password'><br>
        Email: <input name='email'><br>
        <button type='submit'>Register</button>
    </form>
    """


# ─── ROUTE: Dashboard ───────────────────────────────────────────────────────

@app.route("/dashboard")
def dashboard():
    # VULNERABILITY #6: No authentication check — anyone can access dashboard
    username = session.get("username", "Guest")
    return f"<h1>Welcome, {username}!</h1><a href='/admin'>Admin Panel</a>"


# ─── ROUTE: Admin Panel ─────────────────────────────────────────────────────

@app.route("/admin")
def admin():
    # VULNERABILITY #6: No role-based authorization check
    conn = get_db()
    users = conn.execute("SELECT id, username, email, role FROM users").fetchall()
    conn.close()

    table = "<table border='1'><tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th></tr>"
    for u in users:
        table += f"<tr><td>{u[0]}</td><td>{u[1]}</td><td>{u[2]}</td><td>{u[3]}</td></tr>"
    table += "</table>"
    return f"<h1>Admin Panel</h1>{table}"


# ─── ROUTE: User Profile (IDOR) ─────────────────────────────────────────────

@app.route("/user/<int:user_id>")
def user_profile(user_id):
    # VULNERABILITY #4: IDOR — no check if logged-in user owns this profile
    conn = get_db()
    user = conn.execute("SELECT id, username, email FROM users WHERE id=?", (user_id,)).fetchone()
    conn.close()

    if user:
        return f"<h2>Profile: {user[1]}</h2><p>Email: {user[2]}</p>"
    return "User not found", 404


# ─── ROUTE: Search ──────────────────────────────────────────────────────────

@app.route("/search")
def search():
    query_term = request.args.get("q", "")

    conn = get_db()
    # VULNERABILITY #1: SQL Injection in search
    results = conn.execute(
        f"SELECT username, email FROM users WHERE username LIKE '%{query_term}%'"
    ).fetchall()
    conn.close()

    # VULNERABILITY #2: XSS — search term reflected unsanitized in HTML
    html = f"<h2>Search Results for: {query_term}</h2><ul>"
    for r in results:
        html += f"<li>{r[0]} — {r[1]}</li>"
    html += "</ul>"
    html += "<form><input name='q' value='" + query_term + "'><button>Search</button></form>"
    return html


# ─── ROUTE: Ping (Command Injection) ────────────────────────────────────────

@app.route("/ping")
def ping():
    host = request.args.get("host", "localhost")
    # VULNERABILITY #8: Command Injection — user input passed to shell command
    result = subprocess.check_output(f"ping -c 1 {host}", shell=True, text=True)
    return f"<pre>{result}</pre>"


# ─── ROUTE: File Read (Path Traversal) ──────────────────────────────────────

@app.route("/readfile")
def read_file():
    filename = request.args.get("file", "")
    # VULNERABILITY: Path traversal — no sanitization of filename
    try:
        with open(filename, "r") as f:
            return f"<pre>{f.read()}</pre>"
    except Exception as e:
        return str(e)


# ─── VULNERABILITY #7: Debug mode enabled in production ─────────────────────

if __name__ == "__main__":
    init_db()
    app.run(debug=True, host="0.0.0.0", port=5000)  # debug=True is dangerous in production

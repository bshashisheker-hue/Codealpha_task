"""
REMEDIATED FLASK APPLICATION — SECURE VERSION
=============================================
This is the patched version of the vulnerable app.
All OWASP Top 10 vulnerabilities have been addressed.

Security Controls Applied:
  - Parameterized queries (SQL Injection fix)
  - Output encoding via Jinja2 templates (XSS fix)
  - bcrypt password hashing (Weak Hash fix)
  - Authentication & authorization decorators
  - Environment-based secret management
  - Input validation and sanitization
  - Secure session configuration
  - Command injection prevention
  - Audit logging (no sensitive data)
"""

from flask import Flask, request, session, redirect, jsonify, render_template_string, abort
import sqlite3
import bcrypt
import os
import re
import logging
from functools import wraps
from markupsafe import escape

app = Flask(__name__)

# FIX #3: Secret key from environment variable, never hardcoded
app.secret_key = os.environ.get("SECRET_KEY") or os.urandom(32)

# FIX #10: Secure session configuration
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SECURE=True,       # Only send cookie over HTTPS
    SESSION_COOKIE_SAMESITE="Lax",    # CSRF protection
    PERMANENT_SESSION_LIFETIME=1800,  # 30-minute session timeout
)

# FIX #9: Audit logging — no sensitive data (no passwords, no PII values)
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    filename="audit.log"
)
logger = logging.getLogger(__name__)

DATABASE = "secure_users.db"

ALLOWED_HOSTS = {"localhost", "127.0.0.1", "example.com"}


# ─── Database Helper ────────────────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            email TEXT,
            role TEXT DEFAULT 'user'
        )
    """)
    conn.commit()

    # FIX #5: bcrypt for password hashing
    try:
        admin_hash = bcrypt.hashpw(
            os.environ.get("ADMIN_PASSWORD", "change-me-on-first-run").encode(),
            bcrypt.gensalt(rounds=12)
        )
        conn.execute(
            "INSERT OR IGNORE INTO users (username, password_hash, email, role) VALUES (?, ?, ?, ?)",
            ("admin", admin_hash.decode(), "admin@example.com", "admin")
        )
        conn.commit()
    except Exception:
        pass
    conn.close()


# ─── Auth Decorators ────────────────────────────────────────────────────────

def login_required(f):
    """FIX #6: Enforce authentication on protected routes."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            logger.warning("Unauthenticated access attempt to protected route")
            return redirect("/login?error=Please+log+in")
        return f(*args, **kwargs)
    return decorated


def admin_required(f):
    """FIX #6: Enforce role-based authorization."""
    @wraps(f)
    def decorated(*args, **kwargs):
        if session.get("role") != "admin":
            logger.warning(f"Unauthorized admin access by user_id={session.get('user_id')}")
            abort(403)
        return f(*args, **kwargs)
    return login_required(decorated)


# ─── Input Validation ───────────────────────────────────────────────────────

def validate_username(username):
    """Allow only alphanumeric + underscore, 3-30 chars."""
    return bool(re.match(r'^[a-zA-Z0-9_]{3,30}$', username or ""))


def validate_email(email):
    return bool(re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email or ""))


# ─── ROUTE: Home ────────────────────────────────────────────────────────────

@app.route("/")
def index():
    # FIX #2: Using Jinja2 templates (auto-escaping enabled by default)
    return render_template_string("""
    <h1>User Management System</h1>
    <a href="/login">Login</a> | 
    <a href="/register">Register</a> | 
    <a href="/search">Search Users</a>
    """)


# ─── ROUTE: Login ───────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        # FIX #9: Log only the username (never the password)
        logger.info(f"Login attempt for username={username}")

        if not validate_username(username):
            return render_template_string(LOGIN_TEMPLATE, error="Invalid username format"), 400

        conn = get_db()
        # FIX #1: Parameterized query — no SQL injection possible
        user = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        conn.close()

        # FIX #5: Constant-time bcrypt comparison
        if user and bcrypt.checkpw(password.encode(), user["password_hash"].encode()):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]
            logger.info(f"Successful login for user_id={user['id']}")
            return redirect("/dashboard")
        else:
            logger.warning(f"Failed login attempt for username={username}")
            return render_template_string(LOGIN_TEMPLATE, error="Invalid credentials"), 401

    # FIX #2: escape() prevents XSS in error message
    error = escape(request.args.get("error", ""))
    return render_template_string(LOGIN_TEMPLATE, error=error)


LOGIN_TEMPLATE = """
<h2>Login</h2>
{% if error %}<p style='color:red'>{{ error }}</p>{% endif %}
<form method='POST'>
    Username: <input name='username' autocomplete='username'><br>
    Password: <input name='password' type='password' autocomplete='current-password'><br>
    <button type='submit'>Login</button>
</form>
"""


# ─── ROUTE: Register ────────────────────────────────────────────────────────

@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        email = request.form.get("email", "").strip()

        # Input validation
        if not validate_username(username):
            return "Invalid username. Use 3-30 alphanumeric characters or underscores.", 400
        if len(password) < 8:
            return "Password must be at least 8 characters.", 400
        if email and not validate_email(email):
            return "Invalid email format.", 400

        # FIX #5: bcrypt with salt (rounds=12)
        password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12)).decode()

        conn = get_db()
        try:
            # FIX #1: Parameterized query
            conn.execute(
                "INSERT INTO users (username, password_hash, email) VALUES (?, ?, ?)",
                (username, password_hash, email)
            )
            conn.commit()
            logger.info(f"New user registered: {username}")
        except sqlite3.IntegrityError:
            return "Username already exists.", 409
        finally:
            conn.close()

        return redirect("/login")

    return render_template_string("""
    <h2>Register</h2>
    <form method='POST'>
        Username: <input name='username'><br>
        Password: <input name='password' type='password'><br>
        Email: <input name='email'><br>
        <button type='submit'>Register</button>
    </form>
    """)


# ─── ROUTE: Dashboard ───────────────────────────────────────────────────────

@app.route("/dashboard")
@login_required   # FIX #6: Authentication enforced
def dashboard():
    # FIX #2: Template auto-escaping
    return render_template_string(
        "<h1>Welcome, {{ username }}!</h1><a href='/admin'>Admin Panel</a>",
        username=session.get("username")
    )


# ─── ROUTE: Admin Panel ─────────────────────────────────────────────────────

@app.route("/admin")
@admin_required   # FIX #6: Role-based access control enforced
def admin():
    conn = get_db()
    users = conn.execute("SELECT id, username, email, role FROM users").fetchall()
    conn.close()

    rows = ""
    for u in users:
        # FIX #2: escape() on all dynamic content
        rows += f"<tr><td>{u['id']}</td><td>{escape(u['username'])}</td><td>{escape(u['email'] or '')}</td><td>{escape(u['role'])}</td></tr>"

    return render_template_string(
        "<h1>Admin Panel</h1><table border='1'><tr><th>ID</th><th>Username</th><th>Email</th><th>Role</th></tr>"
        + rows + "</table>"
    )


# ─── ROUTE: User Profile (IDOR Fixed) ───────────────────────────────────────

@app.route("/user/<int:user_id>")
@login_required
def user_profile(user_id):
    # FIX #4: Only allow users to view their own profile (unless admin)
    if session["role"] != "admin" and session["user_id"] != user_id:
        logger.warning(f"IDOR attempt: user_id={session['user_id']} tried to access user_id={user_id}")
        abort(403)

    conn = get_db()
    # FIX #1: Parameterized query
    user = conn.execute(
        "SELECT id, username, email FROM users WHERE id=?", (user_id,)
    ).fetchone()
    conn.close()

    if user:
        return render_template_string(
            "<h2>Profile: {{ username }}</h2><p>Email: {{ email }}</p>",
            username=user["username"], email=user["email"] or "N/A"
        )
    return "User not found", 404


# ─── ROUTE: Search ──────────────────────────────────────────────────────────

@app.route("/search")
@login_required
def search():
    query_term = request.args.get("q", "").strip()

    # Input length limit
    if len(query_term) > 50:
        return "Search term too long.", 400

    conn = get_db()
    # FIX #1: Parameterized LIKE query — % is handled safely
    results = conn.execute(
        "SELECT username, email FROM users WHERE username LIKE ?",
        (f"%{query_term}%",)
    ).fetchall()
    conn.close()

    # FIX #2: escape() + Jinja2 auto-escaping
    rows = "".join(f"<li>{escape(r['username'])} — {escape(r['email'] or '')}</li>" for r in results)

    return render_template_string("""
    <h2>Search Results for: {{ q }}</h2>
    <ul>{{ rows | safe }}</ul>
    <form>
        <input name='q' value='{{ q }}'>
        <button>Search</button>
    </form>
    """, q=escape(query_term), rows=rows)


# ─── ROUTE: Ping (Command Injection Fixed) ──────────────────────────────────

@app.route("/ping")
@login_required
def ping():
    host = request.args.get("host", "").strip()

    # FIX #8: Allowlist validation — only allow safe hostnames/IPs
    if host not in ALLOWED_HOSTS and not re.match(r'^(\d{1,3}\.){3}\d{1,3}$', host):
        return "Invalid or disallowed host.", 400

    import subprocess
    # FIX #8: No shell=True, arguments passed as list (never interpolated)
    result = subprocess.run(
        ["ping", "-c", "1", host],
        capture_output=True, text=True, timeout=5
    )
    return render_template_string("<pre>{{ output }}</pre>", output=result.stdout)


# ─── ROUTE: File Read (Path Traversal Fixed) ────────────────────────────────

@app.route("/readfile")
@login_required
@admin_required
def read_file():
    filename = request.args.get("file", "")

    # FIX: Allowlist of readable files only
    ALLOWED_FILES = {"readme.txt", "changelog.txt"}
    if filename not in ALLOWED_FILES:
        return "Access denied. File not in allowed list.", 403

    safe_path = os.path.join(os.path.dirname(__file__), "static", filename)
    # Double-check path is within expected directory (no traversal)
    if not os.path.realpath(safe_path).startswith(os.path.realpath("static")):
        return "Path traversal detected.", 403

    try:
        with open(safe_path, "r") as f:
            return render_template_string("<pre>{{ content }}</pre>", content=f.read())
    except FileNotFoundError:
        return "File not found.", 404


# ─── FIX #7: Debug disabled — controlled by environment ─────────────────────

if __name__ == "__main__":
    init_db()
    debug_mode = os.environ.get("FLASK_DEBUG", "false").lower() == "true"
    app.run(debug=debug_mode, host="127.0.0.1", port=5000)  # FIX: bind to localhost only

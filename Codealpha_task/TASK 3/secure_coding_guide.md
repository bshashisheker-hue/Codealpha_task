# Secure Coding Best Practices — Python & Flask

> Reference guide for the Cybersecurity Internship Secure Code Review project.

---

## 1. Injection Prevention

### SQL Injection
**Never** concatenate user input into SQL strings.

```python
# ❌ VULNERABLE
query = f"SELECT * FROM users WHERE username = '{username}'"

# ✅ SECURE — parameterized query
query = conn.execute("SELECT * FROM users WHERE username = ?", (username,))
```

**Use an ORM** (SQLAlchemy) for additional abstraction:
```python
from sqlalchemy.orm import Session
user = session.query(User).filter(User.username == username).first()
```

### Command Injection
Always pass arguments as a list; never use `shell=True` with user input.

```python
# ❌ VULNERABLE
subprocess.check_output(f"ping -c 1 {host}", shell=True)

# ✅ SECURE
subprocess.run(["ping", "-c", "1", host], shell=False, timeout=5)
```

---

## 2. Output Encoding (XSS Prevention)

Use templating engines with auto-escaping enabled (Jinja2 does this by default).

```python
# ❌ VULNERABLE — raw f-string HTML
return f"<p>Hello {username}</p>"

# ✅ SECURE — Jinja2 auto-escaping
return render_template_string("<p>Hello {{ username }}</p>", username=username)

# ✅ Also secure — explicit escape
from markupsafe import escape
return f"<p>Hello {escape(username)}</p>"
```

**Content-Security-Policy header** (extra layer of XSS defence):
```python
# Using Flask-Talisman
from flask_talisman import Talisman
Talisman(app, content_security_policy={
    'default-src': "'self'",
    'script-src': "'self'"
})
```

---

## 3. Authentication

### Password Hashing — use bcrypt
```python
import bcrypt

# On registration
password_hash = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12))

# On login — constant-time comparison (prevents timing attacks)
is_valid = bcrypt.checkpw(password.encode('utf-8'), stored_hash)
```

**Algorithm comparison:**

| Algorithm | Suitable for Passwords? | Reason |
|-----------|------------------------|--------|
| MD5 | ❌ No | Broken, no salt, too fast |
| SHA-1 | ❌ No | Broken |
| SHA-256 | ❌ No | Too fast (10B/sec on GPU) |
| bcrypt | ✅ Yes | Slow by design, auto-salted |
| scrypt | ✅ Yes | Memory-hard |
| argon2 | ✅ Yes | Modern, recommended by NIST |

### Login Rate Limiting
```python
from flask_limiter import Limiter

limiter = Limiter(app, key_func=lambda: request.remote_addr)

@app.route("/login", methods=["POST"])
@limiter.limit("5 per minute")
def login():
    ...
```

---

## 4. Session Management

```python
app.config.update(
    SECRET_KEY=os.environ.get("SECRET_KEY") or os.urandom(32),
    SESSION_COOKIE_HTTPONLY=True,     # No JS access to session cookie
    SESSION_COOKIE_SECURE=True,       # HTTPS only
    SESSION_COOKIE_SAMESITE="Lax",    # CSRF protection
    PERMANENT_SESSION_LIFETIME=1800,  # 30 minutes
)

# Regenerate session on login (prevents session fixation)
session.clear()
session["user_id"] = user.id
```

---

## 5. Access Control

### Authentication Decorator
```python
from functools import wraps

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if "user_id" not in session:
            return redirect("/login")
        return f(*args, **kwargs)
    return decorated
```

### Role-Based Access Control (RBAC)
```python
def require_role(*roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if session.get("role") not in roles:
                abort(403)
            return f(*args, **kwargs)
        return decorated
    return decorator

@app.route("/admin")
@login_required
@require_role("admin", "superuser")
def admin_panel():
    ...
```

### IDOR Prevention
```python
@app.route("/user/<int:user_id>")
@login_required
def user_profile(user_id):
    # Always verify ownership
    if session["role"] != "admin" and session["user_id"] != user_id:
        abort(403)
```

---

## 6. Secrets Management

```python
# ❌ Never hardcode secrets
SECRET_KEY = "my-secret-key"
DB_PASSWORD = "admin123"

# ✅ Use environment variables
import os
SECRET_KEY = os.environ.get("SECRET_KEY")
DB_URL = os.environ.get("DATABASE_URL")

# ✅ For production: use a secrets manager
# AWS Secrets Manager, HashiCorp Vault, Azure Key Vault
```

**`.env` pattern (development only):**
```bash
# .env file (add to .gitignore — NEVER commit this)
SECRET_KEY=very-long-random-string-here
DATABASE_URL=postgresql://user:pass@localhost/mydb
```

```python
# Load with python-dotenv
from dotenv import load_dotenv
load_dotenv()
```

---

## 7. Input Validation

```python
import re

def validate_username(username: str) -> bool:
    """Allowlist approach — only allow known-good patterns."""
    return bool(re.match(r'^[a-zA-Z0-9_]{3,30}$', username or ""))

def validate_email(email: str) -> bool:
    return bool(re.match(r'^[^@\s]+@[^@\s]+\.[^@\s]+$', email or ""))

# Always validate before processing
if not validate_username(request.form.get("username")):
    return "Invalid username", 400
```

**Principles:**
- **Allowlist** (accept known-good) > Denylist (reject known-bad)
- Validate **type**, **length**, **format**, and **range**
- Reject invalid input early — don't try to sanitize and proceed

---

## 8. Logging Best Practices

```python
import logging

logger = logging.getLogger(__name__)

# ❌ NEVER log sensitive data
logger.debug(f"Login: user={username} password={password}")

# ✅ Log security events — without sensitive values
logger.info(f"Login attempt for username={username}")
logger.warning(f"Failed login for username={username} from IP={request.remote_addr}")
logger.info(f"Successful login for user_id={user_id}")

# ✅ Log security events with context
logger.warning(f"IDOR attempt: user_id={session['user_id']} tried user_id={target_id}")
logger.error(f"Admin access denied for user_id={session['user_id']}")
```

**What to log:**
- Authentication events (success + failure) with timestamp and IP
- Authorization failures
- Input validation failures (possible attack probing)
- Significant data access (admin viewing sensitive records)

**What NOT to log:**
- Passwords (even hashed)
- Session tokens
- Full SQL queries (may contain credentials)
- PII beyond what's necessary

---

## 9. Dependency Security

```bash
# Scan for known vulnerable packages
pip install pip-audit
pip-audit

# Or with Safety
pip install safety
safety check

# Add to CI/CD pipeline
pip-audit --strict   # Fails build if vulnerabilities found
```

```text
# requirements.txt — pin exact versions
flask==3.0.3
bcrypt==4.1.3
markupsafe==2.1.5
flask-limiter==3.7.0
```

---

## 10. CI/CD Security Integration

```yaml
# .github/workflows/security.yml
name: Security Scan
on: [push, pull_request]

jobs:
  bandit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v3
      - run: pip install bandit pip-audit
      - run: bandit -r . -l -ii --exit-zero
      - run: pip-audit
```

---

## Quick Reference Card

| Category | Do | Don't |
|----------|----|-------|
| SQL | Parameterized queries | String interpolation |
| Passwords | bcrypt (rounds≥12) | MD5, SHA1, SHA256 |
| HTML output | Jinja2 / escape() | f-string HTML |
| Secrets | Environment vars | Hardcode in code |
| Session | HttpOnly + Secure + SameSite | Default config |
| Input | Allowlist validation | Trust user input |
| Commands | List args, shell=False | shell=True with input |
| Logging | Event + user_id | Passwords, tokens |
| Access | Verify on every request | Assume client trust |

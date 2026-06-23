# Remediation Checklist

**Project:** Secure Code Review — Flask Web App  
**Status Tracking for:** `vulnerable_app/app.py` → `remediated_app/app.py`

---

## Pre-Deployment Security Checklist

### 🔴 Critical — Must Fix Before Any Deployment

- [x] **SQL-01**: Replace f-string SQL in `/login` with parameterized query
- [x] **SQL-02**: Replace f-string SQL in `/register` with parameterized query  
- [x] **SQL-03**: Replace f-string SQL in `/search` LIKE clause with `?` placeholder
- [x] **CMD-01**: Remove `shell=True` from `subprocess.check_output` in `/ping`
- [x] **CMD-02**: Validate `host` parameter against allowlist before passing to subprocess
- [x] **XSS-01**: Escape `error` parameter in `/login` response
- [x] **XSS-02**: Escape `query_term` in `/search` response and form value attribute
- [x] **XSS-03**: Replace f-string HTML with Jinja2 `render_template_string` for auto-escaping

---

### 🟠 High — Fix Before Production

- [x] **AUTH-01**: Add `@login_required` decorator to `/dashboard`
- [x] **AUTH-02**: Add `@login_required` + `@admin_required` to `/admin`
- [x] **AUTH-03**: Add `@login_required` to `/user/<id>` route
- [x] **AUTH-04**: Add ownership check in `/user/<id>` (IDOR fix)
- [x] **CRED-01**: Move `app.secret_key` to `os.environ.get("SECRET_KEY")`
- [x] **CRED-02**: Remove hardcoded `DB_PASSWORD = "admin123"`
- [x] **CRED-03**: Remove hardcoded `ADMIN_PASSWORD = "password"`
- [x] **CRYPTO-01**: Replace `hashlib.md5()` in `/login` with `bcrypt.checkpw()`
- [x] **CRYPTO-02**: Replace `hashlib.md5()` in `/register` with `bcrypt.hashpw()`
- [x] **CRYPTO-03**: Replace `hashlib.md5()` in `init_db()` seed data
- [x] **SESSION-01**: Add `SESSION_COOKIE_HTTPONLY=True` to app config
- [x] **SESSION-02**: Add `SESSION_COOKIE_SECURE=True` to app config
- [x] **SESSION-03**: Add `SESSION_COOKIE_SAMESITE="Lax"` to app config
- [x] **SESSION-04**: Call `session.clear()` before setting new session on login

---

### 🟡 Medium — Fix Before Public Exposure

- [x] **DEBUG-01**: Change `debug=True` → `debug=os.environ.get("FLASK_DEBUG") == "true"`
- [x] **DEBUG-02**: Change `host="0.0.0.0"` → `host="127.0.0.1"` (localhost only)
- [x] **LOG-01**: Remove `password` from login debug log line
- [x] **LOG-02**: Remove SQL query from debug log (query may contain user data)
- [x] **PATH-01**: Restrict `/readfile` to allowlist of filenames
- [x] **PATH-02**: Add `os.path.realpath()` check to prevent directory traversal

---

### 🟢 Best Practices — Recommended Hardening

- [ ] **HEADER-01**: Install `Flask-Talisman` and enable CSP, HSTS headers
- [ ] **RATE-01**: Add `Flask-Limiter` rate limiting on `/login` (e.g. 5 req/min)
- [ ] **CSRF-01**: Enable Flask-WTF CSRF protection on all forms
- [ ] **INPUT-01**: Add username regex validation (alphanumeric + underscore, 3-30 chars)
- [ ] **INPUT-02**: Add minimum password length check (≥ 8 characters)
- [ ] **INPUT-03**: Add email format validation on registration
- [ ] **LOG-03**: Add structured audit logging for all login events (success + failure)
- [ ] **LOG-04**: Log all admin actions with `user_id` and timestamp
- [ ] **CI-01**: Add `bandit` to CI/CD pipeline (`bandit -r . -l -ii` → fail on High+)
- [ ] **DEPS-01**: Add `pip-audit` or `safety` to scan for vulnerable dependencies
- [ ] **SESSION-05**: Set `PERMANENT_SESSION_LIFETIME` to 30 minutes
- [ ] **DB-01**: Use a proper database with connection pooling for production (not SQLite)
- [ ] **ENV-01**: Create `.env.example` template; add `.env` to `.gitignore`

---

## Verification Steps

After applying fixes, verify each remediation:

```bash
# 1. Re-run Bandit — should show 0 High/Critical
bandit -r remediated_app/ -l -ii

# 2. Re-run custom analyzer
python tools/static_analyzer.py remediated_app/app.py

# 3. Manual testing — try SQL injection
curl "http://localhost:5000/login" -d "username=admin'--&password=x"
# Expected: 401 Unauthorized (not login success)

# 4. Test XSS
curl "http://localhost:5000/login?error=<script>alert(1)</script>"
# Expected: &lt;script&gt; encoded in response

# 5. Test command injection
curl "http://localhost:5000/ping?host=localhost;id"
# Expected: 400 Bad Request

# 6. Test IDOR
curl "http://localhost:5000/user/1" -H "Cookie: session=<other_user_session>"
# Expected: 403 Forbidden
```

---

## Sign-Off

| Reviewer | Date | Status |
|----------|------|--------|
| Intern (Static Analysis) | June 2026 | ✅ Complete |
| Intern (Manual Review) | June 2026 | ✅ Complete |
| Remediation Applied | June 2026 | ✅ Complete |

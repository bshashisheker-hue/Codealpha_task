# 🔐 Secure Code Review — Python Flask Web Application

> **Cybersecurity Internship Project** | Static Analysis + Manual Inspection | OWASP Top 10 Coverage

---

## 📌 Project Overview

This project performs a comprehensive **Secure Code Review** on a deliberately vulnerable Python Flask web application. It demonstrates how to identify, analyze, and remediate common security vulnerabilities using both **manual inspection** and **automated static analysis tools**.

---

## 📁 Repository Structure

```
secure-code-review/
│
├── vulnerable_app/          # Target application with intentional vulnerabilities
│   ├── app.py               # Main Flask application (vulnerable version)
│   ├── db.py                # Database helper (vulnerable)
│   └── requirements.txt     # Dependencies
│
├── remediated_app/          # Patched, secure version of the application
│   ├── app.py               # Secure Flask application
│   ├── db.py                # Secure database helper
│   └── requirements.txt     # Updated dependencies
│
├── tools/
│   ├── static_analyzer.py   # Custom static analysis script
│   └── run_bandit.sh        # Bandit SAST tool runner script
│
├── reports/
│   ├── vulnerability_report.md     # Full findings document
│   ├── bandit_output.txt           # Raw Bandit SAST output
│   └── remediation_checklist.md   # Step-by-step fixes
│
├── docs/
│   └── secure_coding_guide.md     # Best practices reference
│
└── README.md
```

---

## 🎯 Vulnerabilities Covered (OWASP Top 10)

| # | Vulnerability | Severity | Status |
|---|--------------|----------|--------|
| 1 | SQL Injection | 🔴 Critical | ✅ Fixed |
| 2 | Cross-Site Scripting (XSS) | 🔴 Critical | ✅ Fixed |
| 3 | Hardcoded Credentials | 🟠 High | ✅ Fixed |
| 4 | Insecure Direct Object Reference (IDOR) | 🟠 High | ✅ Fixed |
| 5 | Weak Password Hashing (MD5) | 🟠 High | ✅ Fixed |
| 6 | Missing Authentication on Sensitive Routes | 🟠 High | ✅ Fixed |
| 7 | Debug Mode Enabled in Production | 🟡 Medium | ✅ Fixed |
| 8 | Command Injection | 🔴 Critical | ✅ Fixed |
| 9 | Sensitive Data Exposure in Logs | 🟡 Medium | ✅ Fixed |
| 10 | Broken Session Management | 🟠 High | ✅ Fixed |

---

## 🛠️ Tools Used

| Tool | Type | Purpose |
|------|------|---------|
| **Bandit** | SAST | Python security linter |
| **custom static_analyzer.py** | SAST | Pattern-based vulnerability scanner |
| **Manual Code Review** | Manual | Logic flaws, business logic bugs |
| **OWASP Guidelines** | Reference | Vulnerability classification |

---

## 🚀 Getting Started

### Prerequisites
```bash
pip install flask bandit
```

### Run the Vulnerable App (for testing only)
```bash
cd vulnerable_app
pip install -r requirements.txt
python app.py
```

### Run the Secure App
```bash
cd remediated_app
pip install -r requirements.txt
python app.py
```

### Run Static Analysis
```bash
# Using Bandit
bash tools/run_bandit.sh

# Using custom analyzer
python tools/static_analyzer.py vulnerable_app/app.py
```

---

## 📊 Key Findings Summary

- **10 vulnerabilities** identified across 2 source files
- **3 Critical**, **5 High**, **2 Medium** severity issues
- **100%** of vulnerabilities remediated in the patched version
- Estimated risk reduction: **~94%** based on CVSS scoring

---

## 📚 Learning Objectives

- Understand the OWASP Top 10 vulnerability categories
- Apply static analysis tools (Bandit) to Python codebases
- Perform manual code inspection techniques
- Write secure Flask/Python code following industry best practices
- Document findings in a professional security report format

---

## 👨‍💻 Author

**Cybersecurity Intern**  
Internship Project — Secure Code Review Module  
Tools: Python, Flask, Bandit, OWASP Top 10

---

## ⚠️ Disclaimer

The `vulnerable_app/` is **intentionally insecure** for educational purposes. Do **NOT** deploy it in any production or public environment.

#!/usr/bin/env python3
"""
static_analyzer.py
==================
Custom Pattern-Based Static Security Analyzer for Python Code
Cybersecurity Internship Project — Secure Code Review

Usage:
    python static_analyzer.py <target_file.py>

Output:
    Console report of identified vulnerabilities with line numbers,
    severity ratings, and remediation recommendations.
"""

import re
import sys
import os
from dataclasses import dataclass
from typing import List


# ─── Vulnerability Data Model ───────────────────────────────────────────────

@dataclass
class Finding:
    vuln_id: str
    title: str
    severity: str       # CRITICAL / HIGH / MEDIUM / LOW / INFO
    line_number: int
    code_snippet: str
    description: str
    recommendation: str
    cwe: str            # CWE reference number
    owasp: str          # OWASP Top 10 category


# ─── Detection Patterns ─────────────────────────────────────────────────────

PATTERNS = [
    {
        "id": "SEC-001",
        "title": "SQL Injection (String Interpolation)",
        "severity": "CRITICAL",
        "patterns": [
            r'execute\s*\(\s*f["\'].*\{',
            r'execute\s*\(\s*["\'].*%\s*\(',
            r'execute\s*\(\s*["\'].*\+\s*\w',
            r'execute\s*\(\s*"[^"]*"\s*\+',
        ],
        "description": "SQL query built with user-controlled string interpolation. Attacker can inject arbitrary SQL.",
        "recommendation": "Use parameterized queries: conn.execute('SELECT * FROM users WHERE id=?', (user_id,))",
        "cwe": "CWE-89",
        "owasp": "A03:2021 – Injection",
    },
    {
        "id": "SEC-002",
        "title": "Hardcoded Secret / Credential",
        "severity": "HIGH",
        "patterns": [
            r'secret_key\s*=\s*["\'][^"\']{5,}["\']',
            r'password\s*=\s*["\'][^"\']{3,}["\']',
            r'api_key\s*=\s*["\'][^"\']{5,}["\']',
            r'SECRET\s*=\s*["\'][^"\']+["\']',
            r'PASSWORD\s*=\s*["\'][^"\']+["\']',
        ],
        "description": "Credentials or secret keys hardcoded in source code. Can be exposed via version control.",
        "recommendation": "Store secrets in environment variables: os.environ.get('SECRET_KEY')",
        "cwe": "CWE-798",
        "owasp": "A02:2021 – Cryptographic Failures",
    },
    {
        "id": "SEC-003",
        "title": "Weak Cryptography — MD5/SHA1 for Passwords",
        "severity": "HIGH",
        "patterns": [
            r'hashlib\.md5\(',
            r'hashlib\.sha1\(',
            r'MD5\(',
            r'sha1\(',
        ],
        "description": "MD5 and SHA1 are cryptographically broken and unsuitable for password hashing. No salt, fast to crack.",
        "recommendation": "Use bcrypt, scrypt, or argon2: bcrypt.hashpw(password.encode(), bcrypt.gensalt(rounds=12))",
        "cwe": "CWE-916",
        "owasp": "A02:2021 – Cryptographic Failures",
    },
    {
        "id": "SEC-004",
        "title": "Command Injection via shell=True",
        "severity": "CRITICAL",
        "patterns": [
            r'subprocess\.(check_output|run|call|Popen)\s*\([^)]*shell\s*=\s*True',
            r'os\.system\s*\(',
            r'os\.popen\s*\(',
        ],
        "description": "Shell command executed with user-controlled input. Allows arbitrary OS command execution.",
        "recommendation": "Use shell=False with list arguments: subprocess.run(['ping', '-c', '1', host], shell=False)",
        "cwe": "CWE-78",
        "owasp": "A03:2021 – Injection",
    },
    {
        "id": "SEC-005",
        "title": "Debug Mode Enabled",
        "severity": "MEDIUM",
        "patterns": [
            r'app\.run\([^)]*debug\s*=\s*True',
            r'DEBUG\s*=\s*True',
        ],
        "description": "Flask debug mode exposes interactive debugger and stack traces to end users.",
        "recommendation": "Disable debug in production: debug=os.environ.get('FLASK_DEBUG','false')=='true'",
        "cwe": "CWE-94",
        "owasp": "A05:2021 – Security Misconfiguration",
    },
    {
        "id": "SEC-006",
        "title": "Sensitive Data in Logs",
        "severity": "MEDIUM",
        "patterns": [
            r'log.*password',
            r'log.*passwd',
            r'logger\.\w+\(.*password',
            r'print\(.*password',
        ],
        "description": "Password or credentials written to log files. Logs may be stored or transmitted insecurely.",
        "recommendation": "Never log passwords. Log only username and timestamp for authentication events.",
        "cwe": "CWE-532",
        "owasp": "A09:2021 – Security Logging Failures",
    },
    {
        "id": "SEC-007",
        "title": "Cross-Site Scripting (XSS) — Unescaped Output",
        "severity": "HIGH",
        "patterns": [
            r'return\s+f["\'].*\{.*request\.(args|form|values)',
            r'return\s+f["\'].*\{.*\w+\}.*<',
        ],
        "description": "User-controlled data rendered in HTML response without escaping. Enables script injection.",
        "recommendation": "Use Jinja2 templates (auto-escaping) or markupsafe.escape() on all user input in HTML context.",
        "cwe": "CWE-79",
        "owasp": "A03:2021 – Injection",
    },
    {
        "id": "SEC-008",
        "title": "Missing Authentication Decorator",
        "severity": "HIGH",
        "patterns": [
            r'@app\.route\("[^"]*admin[^"]*"\)\s*\n\s*def\s+\w+',
            r'@app\.route\("[^"]*dashboard[^"]*"\)\s*\n\s*def\s+\w+',
        ],
        "description": "Sensitive route defined without authentication enforcement. Any user can access it.",
        "recommendation": "Apply @login_required and @admin_required decorators to all protected routes.",
        "cwe": "CWE-306",
        "owasp": "A01:2021 – Broken Access Control",
    },
    {
        "id": "SEC-009",
        "title": "Insecure Random — random module",
        "severity": "MEDIUM",
        "patterns": [
            r'import random\b',
            r'random\.random\(',
            r'random\.randint\(',
        ],
        "description": "Python's random module is not cryptographically secure. Do not use for tokens or secrets.",
        "recommendation": "Use os.urandom() or secrets module: import secrets; token = secrets.token_hex(32)",
        "cwe": "CWE-338",
        "owasp": "A02:2021 – Cryptographic Failures",
    },
    {
        "id": "SEC-010",
        "title": "Eval / Exec of User Input",
        "severity": "CRITICAL",
        "patterns": [
            r'\beval\s*\(',
            r'\bexec\s*\(',
            r'compile\s*\(',
        ],
        "description": "Execution of dynamic code derived from user input. Full code injection possible.",
        "recommendation": "Never use eval/exec on user input. Use safe alternatives (JSON parsing, ast.literal_eval for constants).",
        "cwe": "CWE-94",
        "owasp": "A03:2021 – Injection",
    },
]


# ─── Severity Colors for Terminal ───────────────────────────────────────────

COLORS = {
    "CRITICAL": "\033[91m",  # Red
    "HIGH":     "\033[93m",  # Yellow
    "MEDIUM":   "\033[94m",  # Blue
    "LOW":      "\033[92m",  # Green
    "INFO":     "\033[96m",  # Cyan
    "RESET":    "\033[0m",
    "BOLD":     "\033[1m",
    "HEADER":   "\033[95m",
}

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}


# ─── Analyzer Core ──────────────────────────────────────────────────────────

def analyze_file(filepath: str) -> List[Finding]:
    if not os.path.isfile(filepath):
        print(f"Error: File '{filepath}' not found.")
        sys.exit(1)

    with open(filepath, "r", encoding="utf-8") as f:
        lines = f.readlines()

    findings = []

    for rule in PATTERNS:
        combined = re.compile("|".join(rule["patterns"]), re.IGNORECASE | re.MULTILINE)
        full_text = "".join(lines)

        for match in combined.finditer(full_text):
            # Calculate line number
            line_no = full_text[:match.start()].count("\n") + 1
            snippet = lines[line_no - 1].strip() if line_no <= len(lines) else ""

            findings.append(Finding(
                vuln_id=rule["id"],
                title=rule["title"],
                severity=rule["severity"],
                line_number=line_no,
                code_snippet=snippet,
                description=rule["description"],
                recommendation=rule["recommendation"],
                cwe=rule["cwe"],
                owasp=rule["owasp"],
            ))

    # Sort by severity
    findings.sort(key=lambda f: SEVERITY_ORDER.get(f.severity, 99))
    return findings


# ─── Report Printer ─────────────────────────────────────────────────────────

def print_report(filepath: str, findings: List[Finding]):
    C = COLORS
    print(f"\n{C['BOLD']}{C['HEADER']}{'='*70}{C['RESET']}")
    print(f"{C['BOLD']}{C['HEADER']}  SECURE CODE REVIEW — STATIC ANALYSIS REPORT{C['RESET']}")
    print(f"{C['BOLD']}{C['HEADER']}{'='*70}{C['RESET']}")
    print(f"  Target File : {filepath}")
    print(f"  Total Findings: {len(findings)}")

    severity_counts = {}
    for f in findings:
        severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1

    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        count = severity_counts.get(sev, 0)
        color = C.get(sev, "")
        print(f"  {color}{sev}: {count}{C['RESET']}")

    print(f"{C['BOLD']}{C['HEADER']}{'='*70}{C['RESET']}\n")

    if not findings:
        print(f"{C['BOLD']}✅ No vulnerabilities detected!{C['RESET']}\n")
        return

    for i, f in enumerate(findings, 1):
        color = C.get(f.severity, "")
        print(f"{C['BOLD']}[{i}] {f.vuln_id} — {f.title}{C['RESET']}")
        print(f"    Severity : {color}{f.severity}{C['RESET']}")
        print(f"    Line     : {f.line_number}")
        print(f"    Code     : {C['BOLD']}{f.code_snippet[:80]}{C['RESET']}")
        print(f"    CWE      : {f.cwe}")
        print(f"    OWASP    : {f.owasp}")
        print(f"    Issue    : {f.description}")
        print(f"    Fix      : {f.recommendation}")
        print()

    print(f"{C['BOLD']}{C['HEADER']}{'='*70}{C['RESET']}")
    print(f"  Analysis Complete. Review all findings above.")
    print(f"{C['BOLD']}{C['HEADER']}{'='*70}{C['RESET']}\n")


# ─── Markdown Report Export ─────────────────────────────────────────────────

def export_markdown(filepath: str, findings: List[Finding]) -> str:
    lines = ["# Static Analysis Report\n",
             f"**Target:** `{filepath}`  \n",
             f"**Total Findings:** {len(findings)}\n\n",
             "| Severity | Count |\n|----------|-------|\n"]

    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        lines.append(f"| {sev} | {counts.get(sev, 0)} |\n")

    lines.append("\n---\n\n")

    for i, f in enumerate(findings, 1):
        lines.append(f"## [{i}] {f.vuln_id} — {f.title}\n\n")
        lines.append(f"- **Severity:** {f.severity}\n")
        lines.append(f"- **Line:** {f.line_number}\n")
        lines.append(f"- **CWE:** {f.cwe}\n")
        lines.append(f"- **OWASP:** {f.owasp}\n")
        lines.append(f"\n**Code Snippet:**\n```python\n{f.code_snippet}\n```\n\n")
        lines.append(f"**Issue:** {f.description}\n\n")
        lines.append(f"**Recommendation:** {f.recommendation}\n\n---\n\n")

    return "".join(lines)


# ─── Entry Point ────────────────────────────────────────────────────────────

if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python static_analyzer.py <file.py> [--export-md]")
        sys.exit(1)

    target = sys.argv[1]
    findings = analyze_file(target)
    print_report(target, findings)

    if "--export-md" in sys.argv:
        md = export_markdown(target, findings)
        out = target.replace(".py", "_analysis.md")
        with open(out, "w") as mdf:
            mdf.write(md)
        print(f"Markdown report saved: {out}")

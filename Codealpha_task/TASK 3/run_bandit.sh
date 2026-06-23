#!/bin/bash
# ============================================================
# run_bandit.sh — Bandit SAST Scanner Wrapper
# Cybersecurity Internship | Secure Code Review Project
# ============================================================
# Usage:
#   bash tools/run_bandit.sh
#   bash tools/run_bandit.sh vulnerable_app/app.py
# ============================================================

TARGET=${1:-"vulnerable_app/"}
REPORT_DIR="reports"
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
TXT_REPORT="$REPORT_DIR/bandit_output_$TIMESTAMP.txt"
JSON_REPORT="$REPORT_DIR/bandit_output_$TIMESTAMP.json"
HTML_REPORT="$REPORT_DIR/bandit_report_$TIMESTAMP.html"

echo "============================================="
echo "  Bandit Security Scanner"
echo "  Target : $TARGET"
echo "  Output : $REPORT_DIR/"
echo "============================================="

# Check bandit is installed
if ! command -v bandit &> /dev/null; then
    echo "[!] Bandit not installed. Run: pip install bandit"
    exit 1
fi

mkdir -p "$REPORT_DIR"

echo "[*] Running Bandit scan..."

# Run Bandit — all severity/confidence levels, recursive
bandit -r "$TARGET" \
    -l \
    -i \
    --format txt \
    --output "$TXT_REPORT" \
    --exit-zero

echo "[*] Text report saved: $TXT_REPORT"

# Also generate JSON report for programmatic use
bandit -r "$TARGET" \
    -l \
    -i \
    --format json \
    --output "$JSON_REPORT" \
    --exit-zero

echo "[*] JSON report saved: $JSON_REPORT"

# Generate HTML report if supported
bandit -r "$TARGET" \
    -l \
    -i \
    --format html \
    --output "$HTML_REPORT" \
    --exit-zero 2>/dev/null && echo "[*] HTML report saved: $HTML_REPORT"

echo ""
echo "============================================="
echo "  SCAN SUMMARY"
echo "============================================="
cat "$TXT_REPORT"
echo ""
echo "[✓] Scan complete. Reports saved to: $REPORT_DIR/"

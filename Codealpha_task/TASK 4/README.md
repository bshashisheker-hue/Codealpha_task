# 🛡️ Network Intrusion Detection System (NIDS)

A Python-based Network Intrusion Detection System built for a Cybersecurity Internship project. Detects suspicious and malicious network activity using both **signature-based** and **threshold/behavioural** detection, responds automatically to threats, and visualises alerts on a live web dashboard.

---

## 📋 Table of Contents

- [Features](#features)
- [Architecture](#architecture)
- [Detection Capabilities](#detection-capabilities)
- [Project Structure](#project-structure)
- [Quick Start](#quick-start)
- [Usage](#usage)
- [Rules](#writing-custom-rules)
- [Dashboard](#dashboard)
- [Testing](#testing)
- [Live Capture Mode](#live-capture-mode)
- [Response Mechanisms](#response-mechanisms)
- [References](#references)

---

## ✨ Features

| Feature | Details |
|---|---|
| **Signature Detection** | 15+ built-in rules covering SQLi, XSS, Log4Shell, EternalBlue, and more |
| **Threshold Detection** | SYN Flood, Port Scan, Brute Force (SSH/FTP/Telnet/RDP) |
| **Auto Response** | IP blocking via iptables, rate limiting, logging (dry-run safe) |
| **Web Dashboard** | Real-time Chart.js dashboard with timeline, severity ring, and category bar chart |
| **Simulation Mode** | Runs a realistic attack/normal traffic mix — no root or network interface needed |
| **Live Capture Mode** | Real packet sniffing via Scapy (requires root + network interface) |
| **Persistent Logs** | JSON alert log (`logs/alerts.json`) and rotating text log (`logs/nids.log`) |
| **Unit Tests** | Pytest suite covering engine, rules, thresholds, responses, and integration |

---

## 🏗️ Architecture

```
┌───────────────────────────────────────────────────────────┐
│                        NIDS Core                          │
│                                                           │
│  ┌──────────────┐    ┌────────────────┐                   │
│  │ PacketSource │───▶│   NIDS Engine  │                   │
│  │  (Live /     │    │  (Orchestrator)│                   │
│  │   Simulate)  │    └───────┬────────┘                   │
│  └──────────────┘            │                            │
│                    ┌─────────┼─────────┐                  │
│                    ▼         ▼         ▼                  │
│             ┌──────────┐ ┌───────┐ ┌─────────┐           │
│             │   Rule   │ │Thresh-│ │  Alert  │           │
│             │  Engine  │ │  old  │ │ Manager │           │
│             │(Signature│ │Detect.│ │         │           │
│             │  Match)  │ │       │ │ JSON log│           │
│             └──────────┘ └───────┘ └────┬────┘           │
│                                         │                 │
│                                  ┌──────▼──────┐          │
│                                  │  Response   │          │
│                                  │   Engine    │          │
│                                  │(iptables /  │          │
│                                  │ rate-limit) │          │
│                                  └─────────────┘          │
└───────────────────────────────────────────────────────────┘
         │ REST API (Flask)
         ▼
  ┌──────────────────┐
  │  Web Dashboard   │  ← Chart.js live charts + alert table
  │  localhost:5000  │
  └──────────────────┘
```

---

## 🔍 Detection Capabilities

### Signature-Based Rules

| Rule ID | Attack | Severity | Category |
|---|---|---|---|
| SIG-001 | SQL Injection (`OR '1'='1`) | HIGH | Web Attack |
| SIG-002 | SQL Injection (UNION SELECT) | HIGH | Web Attack |
| SIG-003 | Cross-Site Scripting (XSS) | MEDIUM | Web Attack |
| SIG-004 | FTP Anonymous Login | MEDIUM | Authentication |
| SIG-005 | Telnet Access | MEDIUM | Insecure Protocol |
| SIG-006 | DNS Amplification | HIGH | DoS |
| SIG-007 | ICMP Ping Sweep | LOW | Reconnaissance |
| SIG-008 | Automated Scanner (curl/wget) | LOW | Reconnaissance |
| SIG-009 | Command Injection | CRITICAL | Web Attack |
| SIG-010 | Directory Traversal | HIGH | Web Attack |
| SIG-011 | SMTP Open Relay Probe | MEDIUM | Email Abuse |
| SIG-012 | EternalBlue/SMB (CVE-2017-0144) | CRITICAL | Exploit |
| SIG-013 | RDP Brute Force Indicator | HIGH | Credential Attack |
| SIG-014 | Log4Shell (CVE-2021-44228) | CRITICAL | Exploit |
| SIG-015 | Cleartext Password in HTTP | MEDIUM | Data Exposure |

### Threshold / Behavioural Detection

| Rule ID | Attack | Trigger | Severity |
|---|---|---|---|
| THRESHOLD-001 | SYN Flood | ≥ 100 SYNs/second from same IP | CRITICAL |
| THRESHOLD-002 | Port Scan | ≥ 20 distinct destination ports | HIGH |
| THRESHOLD-003 | SSH/FTP/Telnet Brute Force | ≥ 10 attempts in 30 seconds | HIGH |

---

## 📁 Project Structure

```
nids-project/
├── src/
│   └── nids_engine.py      # Core engine (Packet, RuleEngine, NIDS, etc.)
├── rules/
│   └── rules.json          # Signature detection rules
├── dashboard/
│   └── app.py              # Flask dashboard + REST API
├── logs/                   # Auto-created at runtime
│   ├── nids.log
│   └── alerts.json
├── tests/
│   └── test_nids.py        # Pytest unit + integration tests
├── requirements.txt
└── README.md
```

---

## 🚀 Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/nids-project.git
cd nids-project

# 2. Create and activate a virtual environment
python -m venv venv
source venv/bin/activate        # Linux/macOS
# venv\Scripts\activate         # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Create the logs directory
mkdir -p logs

# 5. Run in simulation mode (no root required)
python src/nids_engine.py --mode simulate --packets 500
```

---

## 📖 Usage

### CLI Options

```bash
python src/nids_engine.py [OPTIONS]

Options:
  --mode {simulate,live}   Run mode (default: simulate)
  --interface INTERFACE    Network interface for live mode (default: eth0)
  --rules PATH             Path to JSON rules file (default: rules/rules.json)
  --packets N              Packets to process in simulation mode (default: 300)
  --dry-run                Don't execute actual iptables commands (default: True)
```

### Examples

```bash
# Simulate 1000 packets
python src/nids_engine.py --mode simulate --packets 1000

# Live capture on wlan0 (requires sudo)
sudo python src/nids_engine.py --mode live --interface wlan0

# Use custom rules
python src/nids_engine.py --rules /path/to/my_rules.json
```

---

## 📝 Writing Custom Rules

Rules are defined in `rules/rules.json`. Each rule has this structure:

```json
{
  "rule_id": "SIG-100",
  "name": "My Custom Rule",
  "enabled": true,
  "severity": "HIGH",
  "category": "Web Attack",
  "description": "Detects a specific attack pattern",
  "conditions": {
    "protocol":         ["TCP"],
    "dst_port":         [80, 443, 8080],
    "payload_contains": ["malicious_string"],
    "flags":            ["SYN"]
  },
  "reference": "CVE-XXXX-XXXXX"
}
```

**Condition fields (all optional, ANDed together):**

| Field | Type | Description |
|---|---|---|
| `protocol` | list[str] | `TCP`, `UDP`, `ICMP` |
| `dst_port` | list[int] | Destination ports to match |
| `src_port` | list[int] | Source ports to match |
| `payload_contains` | list[str] | All strings must be present (case-insensitive) |
| `flags` | list[str] | TCP flags that must all be set: `SYN`, `ACK`, `FIN`, `RST` |

---

## 📊 Dashboard

```bash
# Start the web dashboard
python dashboard/app.py
# Open http://localhost:5000
```

The dashboard auto-refreshes every 3 seconds and shows:

- **KPI cards** — packets analysed, total alerts, critical/high count, blocked IPs
- **Alert timeline** — alerts over time (line chart)
- **Severity ring** — CRITICAL / HIGH / MEDIUM / LOW breakdown (doughnut chart)
- **Category bar** — top attack categories (horizontal bar chart)
- **Alert table** — last 50 alerts with source/destination, protocol, rule

---

## 🧪 Testing

```bash
# Run all tests with coverage
pytest tests/ -v --cov=src --cov-report=term-missing

# Run a specific test class
pytest tests/test_nids.py::TestRuleEngine -v

# Run just integration tests
pytest tests/test_nids.py::TestNIDSIntegration -v
```

Expected output:
```
tests/test_nids.py::TestPacket::test_basic_attributes        PASSED
tests/test_nids.py::TestRuleEngine::test_sqli_detected       PASSED
tests/test_nids.py::TestThresholdDetector::test_syn_flood    PASSED
...
```

---

## 🔴 Live Capture Mode

Live capture uses [Scapy](https://scapy.net/) and requires root privileges:

```bash
# Install Scapy
pip install scapy

# Run on a specific interface (use `ip a` to list interfaces)
sudo python src/nids_engine.py --mode live --interface eth0
```

> **Note:** Live mode processes actual network traffic. Always run in `--dry-run` mode (default) to avoid unintentional iptables changes in production environments.

---

## 🔒 Response Mechanisms

The `ResponseEngine` maps alert severity to an automated action:

| Severity | Category | Action |
|---|---|---|
| CRITICAL | Any | `BLOCK_IP` — adds iptables DROP rule for source IP |
| HIGH | DoS / Credential Attack | `RATE_LIMIT` — limits packets from source IP |
| HIGH / MEDIUM | Other | `LOG_AND_ALERT` — logs warning, sends console alert |
| LOW | Any | `LOG` — records to log file only |

All actions are **dry-run by default**. Pass `--dry-run` (already the default) to preview without executing system commands.

---

## 📚 References

- [Snort Rules Documentation](https://docs.snort.org/)
- [Suricata Rule Language](https://docs.suricata.io/en/latest/rules/)
- [MITRE ATT&CK Framework](https://attack.mitre.org/)
- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [Scapy Documentation](https://scapy.readthedocs.io/)

---

## 👨‍💻 Author

Built as a Cybersecurity Internship project demonstrating hands-on knowledge of:
- Network traffic analysis
- Intrusion detection system design
- Signature and anomaly-based detection
- Automated incident response
- Security dashboard development

---

## ⚠️ Disclaimer

This tool is for **educational and authorised security testing purposes only**. Do not use on networks or systems you do not own or have explicit permission to monitor. The authors are not responsible for any misuse.

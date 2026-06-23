# 🛡️ PhishGuard — Phishing Attack Awareness Training Module

> **Cybersecurity Internship Project** | Interactive web-based security awareness training

[![HTML5](https://img.shields.io/badge/HTML5-E34F26?style=flat&logo=html5&logoColor=white)](https://developer.mozilla.org/en-US/docs/Web/HTML)
[![CSS3](https://img.shields.io/badge/CSS3-1572B6?style=flat&logo=css3&logoColor=white)](https://developer.mozilla.org/en-US/docs/Web/CSS)
[![JavaScript](https://img.shields.io/badge/JavaScript-F7DF1E?style=flat&logo=javascript&logoColor=black)](https://developer.mozilla.org/en-US/docs/Web/JavaScript)
[![No Dependencies](https://img.shields.io/badge/Dependencies-None-brightgreen)](index.html)

---

## 📋 Overview

**PhishGuard** is a fully interactive, single-file cybersecurity training module focused on phishing attack awareness. Built as a **zero-dependency HTML/CSS/JS** application, it can be opened locally or hosted on any web server — no build tools required.

### Key Statistics Covered
- 3.4 Billion phishing emails are sent every day
- 91% of data breaches start with a phishing attack  
- Average breach cost: $4.9 Million (IBM 2024)

---

## 🎯 Learning Objectives

By the end of this module, learners will be able to:

- ✅ **Identify** red flags in phishing emails (spoofed senders, urgency tactics, suspicious links)
- ✅ **Analyze** URLs for typosquatting, subdomain tricks, and lookalike characters
- ✅ **Recognize** social engineering tactics (pretexting, vishing, smishing, baiting)
- ✅ **Distinguish** between legitimate and fraudulent websites
- ✅ **Apply** best practices to defend against phishing attacks
- ✅ **Respond** correctly when a phishing attack is suspected or successful

---

## 📦 Module Contents

```
phishing-module/
│
├── index.html          # Complete interactive training module (single file)
└── README.md           # This documentation
```

### Training Modules Included

| Module | Topic | Duration |
|--------|-------|----------|
| 📧 | Recognizing Phishing Emails | ~8 min |
| 🎭 | Social Engineering Tactics | ~10 min |
| 🌐 | Fake Website Detection | ~7 min |
| 🛡️ | Best Practices & Defense | ~6 min |
| 📰 | Real-World Case Studies | ~5 min |
| 🎯 | Interactive Quiz (10 questions) | ~5 min |

**Total estimated time: ~40 minutes**

---

## 🚀 How to Use

### Option 1: Open Locally
```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/phishing-awareness-training.git

# Open in any browser — no server needed
open phishing-module/index.html
```

### Option 2: GitHub Pages (Recommended for Sharing)
1. Push to a GitHub repository
2. Go to **Settings → Pages**
3. Set source to **main branch / root**
4. Access via `https://YOUR_USERNAME.github.io/REPO_NAME/phishing-module/`

### Option 3: Any Web Server
```bash
# Python simple server
python3 -m http.server 8080

# Node.js live-server
npx live-server phishing-module/
```

---

## ✨ Features

### 🎓 Educational Content
- **Annotated phishing email** with real attack technique callouts
- **6 phishing attack types** explained with examples (email, spear, whaling, smishing, vishing, clone)
- **6 social engineering tactics** with real-world example scripts
- **URL structure guide** with visual comparisons of real vs. fake domains
- **Side-by-side browser demos** showing legitimate vs. phishing websites

### 🛠️ Interactive Tools
- **URL Analyzer** — Enter any URL to check for phishing indicators:
  - Suspicious TLD detection (.ru, .tk, .xyz, etc.)
  - Subdomain brand spoofing detection
  - HTTP vs HTTPS analysis
  - Lookalike character detection
  - URL shortener detection
  - Suspicious keyword scanning

### 📝 Knowledge Assessment
- **10 scenario-based quiz questions** covering all module topics
- Immediate feedback with detailed explanations for each answer
- Scoring with performance grades (Expert / Proficient / Developing / Needs Review)
- **Printable completion certificate** unlocked at 80%+ score

### 📰 Real-World Case Studies
Five major documented attacks analyzed:
1. **Twitter Bitcoin Scam (2020)** — $120K stolen via social engineering
2. **Change Healthcare (2024)** — $870M+ costs from MFA-less credential theft
3. **SolarWinds (2020)** — Supply chain attack affecting 18,000+ organizations
4. **Uber Breach (2022)** — 18-year-old hacker via WhatsApp pretexting
5. **Google & Facebook BEC (2013-2015)** — $121M stolen via fake invoices

---

## 🎨 Design Features

- 🌑 **Dark cybersecurity-themed UI** — Professional look appropriate for security training
- 📱 **Fully responsive** — Works on desktop, tablet, and mobile
- ⚡ **Zero dependencies** — Pure HTML, CSS, JavaScript; no frameworks, no CDN calls
- 🔄 **Smooth navigation** — Single-page app with tab switching and scroll animations
- 📊 **Reading progress bar** — Visual indicator of training completion

---

## 🧠 Quiz Question Topics

1. Spoofed sender address identification
2. CEO fraud / Business Email Compromise (BEC)
3. URL structure and subdomain phishing
4. Smishing (SMS phishing) recognition
5. HTTPS misconceptions
6. Social engineering tactics identification
7. Incident response when phished
8. Vishing (voice phishing) response
9. Spear phishing definition
10. Defense-in-depth best practices

---

## 📚 References & Further Reading

| Resource | URL |
|----------|-----|
| Anti-Phishing Working Group (APWG) | https://www.antiphishing.org |
| FBI Phishing Resources | https://www.fbi.gov/scams-and-safety/common-scams-and-crimes/spoofing-and-phishing |
| CISA Phishing Guidance | https://www.cisa.gov/phishing |
| NIST Phishing Framework | https://www.nist.gov/cybersecurity |
| Report Phishing | https://reportphishing.antiphishing.org |
| PhishTank (URL checker) | https://www.phishtank.com |

### Data Sources
- FBI Internet Crime Complaint Center (IC3) Report 2023
- IBM Cost of a Data Breach Report 2024  
- APWG Phishing Activity Trends Reports
- Verizon Data Breach Investigations Report (DBIR) 2024

---

## 🔒 Topics Covered In-Depth

### Phishing Email Red Flags
- Suspicious sender addresses and domain spoofing
- Artificial urgency and fear tactics
- Mismatched/shortened URLs
- Unexpected attachments
- Generic greetings
- Requests for sensitive information

### Social Engineering Psychology
- Authority and impersonation
- Scarcity and urgency manipulation
- Pretexting scenarios
- Baiting and quid pro quo
- Cognitive biases exploited (reciprocity, social proof, liking)

### URL & Website Analysis
- Typosquatting (paypa**1**.com, g**0**ogle.com)
- Subdomain tricks (paypal.com.evil.net)
- URL shortener risks
- HTTPS certificate misconceptions
- How to manually verify a URL

### Defensive Measures
- Multi-factor authentication (MFA)
- Password manager usage
- Email filtering and DMARC/DKIM/SPF
- Zero-trust architecture principles
- Incident response procedures
- Reporting channels

---

## 👤 Author

Created for the **Cybersecurity Tasks Internship Program** as an interactive security awareness training deliverable.

---

## 📄 License

This project is created for educational purposes as part of a cybersecurity internship. Feel free to adapt and use it for non-commercial security awareness training.

---

> **💡 Tip for Organizations:** Use this module as a pre-phishing-simulation training tool. Run a simulated phishing campaign 1 week after employees complete the module to measure retention and identify who needs additional support.

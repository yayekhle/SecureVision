<div align="center">

# 🛡️ SecureVision

### Vulnerability Management Platform

**A professional DevSecOps platform for Python projects — multi-scanner, real-time dashboard, one-click auto-fix, MITRE ATT&CK mapping, and full remediation tracking.**

[![Python](https://img.shields.io/badge/Python-3.10+-3776ab?style=flat-square&logo=python&logoColor=white)](https://python.org)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.111-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com)
[![SQLite](https://img.shields.io/badge/SQLite-3-003b57?style=flat-square&logo=sqlite&logoColor=white)](https://sqlite.org)
[![License](https://img.shields.io/badge/License-MIT-22c55e?style=flat-square)](LICENSE)
[![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Kali-000000?style=flat-square&logo=linux&logoColor=white)](https://kali.org)
[![GitHub](https://img.shields.io/badge/GitHub-SecureVision-181717?style=flat-square&logo=github&logoColor=white)](https://github.com/yayekhle/SecureVision)

</div>

---

## 📌 Overview

**SecureVision** is a full-stack security intelligence platform that scans Python projects for known CVEs using three scanners simultaneously (pip-audit, Trivy, Safety), aggregates and deduplicates all findings into a single SQLite database, and provides a dark-themed web UI to explore, fix, and track every vulnerability — all from one place.

The platform was built around a real workflow: scan → analyse → fix → verify → report.

**Built for:**
- 🎓 Academic final-year projects (PFE / graduation projects)
- 🛡️ Cybersecurity labs and red/blue team demonstrations
- 🔧 Real DevSecOps pipelines on Python codebases

---

## ✨ Features

| Feature | Description |
|---|---|
| **Multi-Scanner Engine** | Runs pip-audit, Trivy, and Safety (OSV.dev) simultaneously or individually |
| **Smart Deduplication** | Same CVE found by multiple scanners is counted only once |
| **One-Click Auto-Fix** | Detects your venv, installs patched versions, updates `requirements.txt`, cleans DB |
| **Post-Fix Verification** | Read-only rescan confirms what's fixed vs still vulnerable — no DB inflation |
| **MITRE ATT&CK Mapping** | Maps CVEs to MITRE tactics and techniques |
| **Remediation Tracking** | Per-package status (Open / In-Progress / Fixed / Accepted Risk) with progress bar |
| **SBOM Generation** | Software Bill of Materials via CycloneDX |
| **Risk Scoring** | CVSS-based package risk scores with visual ranking |
| **Export** | CSV, PDF report, and fixed `requirements.txt` download |
| **LAN Accessible** | Serve to any device on the same network — zero config |
| **Dark UI** | Responsive dashboard with Chart.js charts, real-time stats |

---

## 🖥️ Dashboard

![SecureVision Dashboard](https://raw.githubusercontent.com/yayekhle/SecureVision/main/docs/dashboard.png)

> **Security Dashboard** — live severity counters, scanner coverage bar chart, top vulnerable packages, and a recent CVE feed. The example above shows a real scan of the PyGoat project: **105 CVEs** across **20 packages**, with Critical (20), High (40), Medium (33), Low (12) breakdown.

---

## 🗂️ Project Structure

```
SecureVision/
├── backend/
│   ├── app.py                    # FastAPI application entry point
│   ├── database.py               # SQLAlchemy models (Vulnerability, Package, ScanHistory, SBOM)
│   ├── requirements.txt          # Backend Python dependencies
│   ├── routes/
│   │   ├── vulnerabilities.py    # CVE list, stats, dashboard endpoints
│   │   ├── scanners.py           # Scan trigger endpoints (pip-audit, trivy, safety)
│   │   ├── remediation.py        # Remediation advisor, pip fix commands
│   │   ├── analytics.py          # One-click fix, tracking, MITRE ATT&CK, rescan
│   │   ├── sbom.py               # SBOM generation and export
│   │   └── features.py           # Feature flags
│   └── parsers/
│       ├── pip_audit_parser.py   # pip-audit JSON → DB
│       ├── trivy_parser.py       # Trivy JSON → DB
│       └── safety_sbom_parser.py # OSV.dev API → DB
├── frontend/
│   ├── index.html                # Single-page application shell
│   └── static/
│       ├── app.js                # All UI logic and API calls
│       └── style.css             # Dark theme
├── reports/
│   ├── pip-audit/                # pip-audit JSON output files
│   ├── trivy/                    # Trivy JSON output files
│   ├── safety/                   # Safety JSON output files
│   └── sbom/                     # CycloneDX SBOM files
├── scripts/
│   ├── scan_all.sh               # Run all scanners in sequence
│   └── start_platform.sh         # Start backend + frontend together
└── Makefile                      # Convenience targets
```

---

## ⚡ Quick Start

### Prerequisites

- Python 3.10+
- `pip` / `pip3`
- Trivy (optional but recommended for full OS-level scanning)

### 1. Clone

```bash
git clone https://github.com/yayekhle/SecureVision.git
cd SecureVision
```

### 2. Install

```bash
make install
```

This creates a `.venv` virtual environment and installs all backend dependencies, pip-audit, and safety automatically.

### 3. Start

```bash
make start
```

Or manually in two terminals:

```bash
# Terminal 1 — Backend API (port 8001)
source .venv/bin/activate
python -m uvicorn backend.app:app --host 0.0.0.0 --port 8001 --reload

# Terminal 2 — Frontend (port 8080)
cd frontend && python3 -m http.server 8080 --bind 0.0.0.0
```

### 4. Open

```
Local:  http://localhost:8080
LAN:    http://<your-ip>:8080
API:    http://localhost:8001/api/docs
```

---

## 🔍 Running Scans

### Via the UI

Go to **Scanners** in the sidebar, enter your project path (e.g. `/home/user/pygoat`), and click **Run All Scans** — or trigger individual scanners.

You can also click **Run All Scans** from the bottom of the sidebar on any page.

### Via the Makefile

```bash
make scan
```

### Via the API

```bash
# All scanners at once
curl -X POST "http://localhost:8001/scan/run?target_path=/home/user/pygoat"

# Individual scanners
curl -X POST "http://localhost:8001/scan/pip-audit?target_path=/home/user/pygoat"
curl -X POST "http://localhost:8001/scan/safety?target_path=/home/user/pygoat"
curl -X POST "http://localhost:8001/scan/trivy?target_path=/home/user/pygoat"
```

> Safety uses the free [OSV.dev](https://osv.dev) API — no API key required.

---

## 🔧 One-Click Fix

The **One-Click Fix** page is the core remediation workflow:

1. Enter your project path (e.g. `/home/user/pygoat`)
2. Click **Dry Run** to preview what will be installed without making changes
3. Click **Execute Fixes** to:
   - Auto-detect the project virtualenv (deep recursive search for `pyvenv.cfg`)
   - Run `pip install <package>>=<best_fix_version> --upgrade` for every vulnerable package
   - Rewrite `requirements.txt` with the new safe pinned versions
   - Remove fixed package rows from the database immediately
4. Click **Rescan After Fix** to verify — read-only, nothing is written to the DB

### How the best fix version is chosen

Trivy reports multiple fix versions as a comma-separated string (e.g. `"6.0.4, 5.2.13, 4.2.30"` for Django). SecureVision splits on commas, parses each candidate with `packaging.version.Version`, and picks the **highest valid version** — so Django will correctly use `pip install 'django>=6.0.4'`.

---

## 🛡️ Scanner Setup

### pip-audit

```bash
pip install pip-audit
```

Scans `requirements.txt` and installed packages against the OSV and PyPI Advisory databases.

### Safety (built-in — no key needed)

Uses the free `https://api.osv.dev/v1/query` endpoint. No account or API key required. Automatically available once the platform is running.

### Trivy

```bash
# Kali / Debian / Ubuntu
sudo apt install trivy

# Universal install script
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin
```

Performs a full filesystem scan with NVD-sourced CVSS scores including OS packages and Python libraries.

### CycloneDX SBOM

```bash
pip install cyclonedx-bom
```

Generates a Software Bill of Materials for the SBOM viewer page.

---

## 📊 UI Pages

| Page | Section | Description |
|---|---|---|
| **Dashboard** | Overview | Live CVE counters, severity donut chart, scanner coverage bars, top vulnerable packages, recent CVE feed |
| **Vulnerabilities** | Findings | Full CVE table — search, filter by severity/scanner, sortable columns, details modal |
| **Packages** | Findings | Package risk ranking by CVSS score, vulnerability count, compare tool |
| **Remediation** | Findings | Per-package pip fix commands, full CVE list, export fixed `requirements.txt` |
| **Compliance** | Intelligence | OWASP compliance framework overview |
| **MITRE ATT&CK** | Intelligence | Maps CVEs to MITRE tactics and techniques |
| **One-Click Fix** | Intelligence | Automated fix executor — dry-run, execute, verify, rescan |
| **Rem. Tracking** | Intelligence | Remediation progress tracker with 0–100% progress bar |
| **Scanners** | Operations | Scanner availability status, trigger scans per scanner |
| **SBOM** | Operations | Software Bill of Materials viewer, JSON/CSV export |
| **Reports** | Operations | Raw scanner JSON report files, PDF export |
| **Scan History** | Operations | Historical scan log with timestamps and CVE counts |

---

## 🔌 API Reference

All endpoints are served at `http://localhost:8001` and fully documented at:

```
http://localhost:8001/api/docs
```

### Vulnerabilities

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/vulnerabilities` | List CVEs — filter by `severity`, `scanner`, `package`, `search`, pagination |
| `GET` | `/stats` | Aggregated severity counts |
| `GET` | `/dashboard/stats` | Full dashboard payload (charts, top packages, recent CVEs) |
| `GET` | `/packages` | Packages with risk scores |
| `DELETE` | `/vulnerabilities/clear` | Wipe all vulnerability data from DB |
| `POST` | `/vulnerabilities/dedup` | Remove exact duplicate rows |

### Scanners

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/scan/pip-audit?target_path=...` | Run pip-audit |
| `POST` | `/scan/safety?target_path=...` | Run Safety via OSV.dev |
| `POST` | `/scan/trivy?target_path=...` | Run Trivy filesystem scan |
| `POST` | `/scan/run?target_path=...` | Run all scanners |
| `GET` | `/scanners/status` | Check installed scanners |
| `GET` | `/scan-history` | Historical scan records |
| `GET` | `/reports` | List saved report files |

### Remediation & Fix

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/remediation` | Per-package fix advice with pip commands |
| `GET` | `/remediation/pip-requirements` | Download fixed `requirements.txt` |
| `GET` | `/fix-script` | Fix plan (packages, CVEs, best fix versions) |
| `GET` | `/fix-script/download` | Download the generated `.sh` fix script |
| `POST` | `/fix-script/execute?target_path=...&dry_run=false` | Execute fixes via pip |
| `POST` | `/fix-script/verify?target_path=...` | Verify installed versions vs required |
| `POST` | `/fix-script/rescan?target_path=...` | Read-only post-fix check (no DB writes) |

### Tracking & Analytics

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/tracking` | Remediation tracking status per package |
| `POST` | `/tracking/update?package=...&status=...` | Update a package status |
| `GET` | `/tracking/export/csv` | Export tracking as CSV |
| `GET` | `/mitre` | MITRE ATT&CK CVE mapping |

### SBOM

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/sbom` | List SBOM components |
| `POST` | `/sbom/generate?target_path=...` | Generate SBOM via CycloneDX |
| `GET` | `/sbom/export/json` | Export SBOM as JSON |
| `GET` | `/sbom/export/csv` | Export SBOM as CSV |
| `GET` | `/sbom/stats` | SBOM statistics |

---

## 🗄️ Database Schema

```
vulnerabilities
├── id               INTEGER   PRIMARY KEY
├── package_name     STRING    e.g. "django"
├── current_version  STRING    e.g. "4.2"
├── vulnerability_id STRING    e.g. "CVE-2025-64459"
├── severity         STRING    critical / high / medium / low / unknown
├── fixed_version    STRING    e.g. "4.2.30" or "6.0.4, 5.2.13, 4.2.30"
├── scanner          STRING    pip-audit / safety / trivy
├── description      TEXT
├── cvss_score       FLOAT
└── published_date   STRING

packages
├── id          INTEGER  PRIMARY KEY
├── name        STRING
├── version     STRING
└── risk_score  FLOAT

scan_history
├── id                     INTEGER   PRIMARY KEY
├── scanner                STRING
├── scan_date              DATETIME
├── vulnerabilities_found  INTEGER
├── duration               FLOAT
└── status                 STRING

sbom_components
├── id       INTEGER  PRIMARY KEY
├── name     STRING
├── version  STRING
└── purl     STRING
```

---

## 🧠 Architecture

```
Browser (port 8080)
       │
       ▼
  index.html  ──►  app.js  ──►  style.css
       │
       │  REST API calls (auto-detects backend host)
       ▼
FastAPI Backend (port 8001, 0.0.0.0)
       │
       ├── /vulnerabilities  ◄── vulnerabilities.py
       ├── /scan/*           ◄── scanners.py
       ├── /remediation      ◄── remediation.py
       ├── /fix-script/*     ◄── analytics.py
       ├── /tracking         ◄── analytics.py
       ├── /mitre            ◄── analytics.py
       └── /sbom/*           ◄── sbom.py
              │
              ▼
       SQLite  (securevision.db)
              │
       ┌──────┴────────────────┐
       │                       │
  Parsers                   Direct API
  ├── pip_audit_parser.py    └── OSV.dev (safety)
  ├── trivy_parser.py
  └── safety_sbom_parser.py
```

The frontend auto-detects the backend URL — no hardcoded IPs:
```js
const API_BASE = `${window.location.protocol}//${window.location.hostname}:8001`;
```

---

## 🚀 LAN Deployment

The backend binds to `0.0.0.0` with open CORS — any device on the same network can access the platform:

```bash
# Find your IP
ip a | grep inet

# Any device on the network can open:
http://192.168.x.x:8080
```

---

## 🛠️ Makefile Targets

```bash
make install    # Create .venv and install all dependencies
make start      # Start backend + frontend together
make backend    # Start backend API only  (port 8001)
make frontend   # Start frontend only     (port 8080)
make scan       # Run all security scanners
make clean      # Delete database and all report files
make help       # Show all targets
```

---

## 📦 Dependencies

### Backend

| Package | Purpose |
|---|---|
| `fastapi` | REST API framework |
| `uvicorn` | ASGI server |
| `sqlalchemy` | ORM and database management |
| `packaging` | Version parsing and comparison |
| `requests` | HTTP client for OSV.dev API |
| `python-multipart` | File upload support |
| `reportlab` | PDF report generation |

### Scanners (installed separately)

| Tool | Install | Purpose |
|---|---|---|
| `pip-audit` | `pip install pip-audit` | Python CVE audit via PyPI/OSV |
| `trivy` | `sudo apt install trivy` | Full filesystem + OS CVE scan |
| `safety` | Built-in (OSV.dev) | No install needed |
| `cyclonedx-bom` | `pip install cyclonedx-bom` | SBOM generation |

---

## 🔄 Typical Workflow

```
1. Start the platform      →  make start
2. Run all scanners        →  Scanners page → Run All Scans
3. Review findings         →  Vulnerabilities page (filter by severity)
4. Check fix plan          →  Remediation Advisor page
5. Execute one-click fix   →  One-Click Fix → enter path → Execute Fixes
6. Verify fixes            →  One-Click Fix → Rescan After Fix
7. Update status           →  Rem. Tracking → mark packages Fixed
8. Export report           →  Reports page → PDF / CSV
```

---

## 🔐 Security Notes

- Intended for **local or LAN use only** — do not expose to the public internet.
- CORS is set to `allow_origins=["*"]` — suitable for a lab, restrict for production.
- The database stores CVE metadata only — no credentials or source code.
- One-Click Fix runs `pip install` on your local system — always review the Dry Run first.
- The Safety scanner sends only package names and versions to the public OSV.dev API — no code is transmitted.

---

## 🧪 Testing with PyGoat

SecureVision was built and tested against [PyGoat](https://github.com/adeyosemanputra/pygoat) — an intentionally vulnerable Django application:

```bash
# Clone PyGoat
git clone https://github.com/adeyosemanputra/pygoat.git /home/user/pygoat

# Install its old vulnerable dependencies
cd /home/user/pygoat
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt

# Scan it from SecureVision
# → Scanners page → enter: /home/user/pygoat → Run All Scans
```

**Expected results with the original PyGoat `requirements.txt`:**

| Package | Version | CVEs | Worst Severity |
|---|---|---|---|
| Django | 4.2 | 43 | Critical |
| cryptography | 39.0.1 | 10+ | High |
| Werkzeug | 2.1.2 | 7 | High |
| Pillow | 9.4.0 | 6 | High |
| urllib3 | 1.26.9 | 5 | High |
| Jinja2 | 3.1.2 | 5 | Medium |
| requests | 2.28.2 | 4 | Medium |

Total: ~105 CVEs across 20 packages.

---

## 📝 Changelog

### v4 — Current
- ✅ One-Click Fix with deep recursive venv auto-detection
- ✅ `requirements.txt` rewritten automatically after fix
- ✅ Post-fix read-only rescan — no DB inflation on verify
- ✅ Correct fix version parsing — comma-separated trivy strings handled
- ✅ CVE deduplication across scanners (same CVE from safety + trivy = 1)
- ✅ Tracking page deduplication — no duplicate package rows
- ✅ DB cleanup after successful fix — rows removed immediately
- ✅ MITRE ATT&CK mapping page
- ✅ PDF and CSV report export
- ✅ SBOM generation and viewer

### v3
- Multi-scanner support (pip-audit + trivy + safety)
- Dashboard with Chart.js visualizations
- Remediation advisor with per-package pip commands
- Scan history tracking

### v2
- FastAPI backend
- SQLite + SQLAlchemy ORM
- Dark theme UI

### v1
- Basic pip-audit integration
- Simple vulnerability table

---

## 🐛 Troubleshooting

| Problem | Solution |
|---|---|
| `API Offline` badge | Run `make backend` and check port 8001 is not in use |
| No vulnerabilities shown | Run a scan first — Scanners page → Run All Scans |
| Scanner not available | `pip install pip-audit` or `sudo apt install trivy` |
| Django fix command error | Ensure venv is inside the project folder and `pyvenv.cfg` exists |
| Duplicate packages in Tracking | `DELETE /vulnerabilities/clear` then rescan |
| Port already in use | Change port in `backend/app.py` and `frontend/static/app.js` |
| Venv not found | Platform searches recursively — venv must be inside the scanned folder |
| Remediation Advisor empty | Run a scan first — the advisor reads from the DB |

---

## 🤝 Contributing

Pull requests are welcome. For major changes please open an issue first.

```bash
git clone https://github.com/yayekhle/SecureVision.git
cd SecureVision
git checkout -b feature/my-feature
# make your changes
git commit -m "Add my feature"
git push origin feature/my-feature
# open a Pull Request on GitHub
```

---

## ❓ FAQ

**Q: Does this work on Windows?**  
A: The Python backend works, but Trivy and the shell scripts are Linux-native. Recommended: Kali Linux, Ubuntu, or Debian.

**Q: Do I need an internet connection to scan?**  
A: Yes — pip-audit and safety query OSV.dev, and trivy downloads its vuln DB on first run. After that trivy works offline with a cached DB.

**Q: Can I scan any Python project, not just PyGoat?**  
A: Yes. Point it at any folder with a `requirements.txt`. The virtualenv is found automatically.

**Q: Why does the CVE count change after multiple scans?**  
A: The same CVE can be reported by multiple scanners. SecureVision deduplicates by CVE ID — but raw scanner row counts are also shown separately for transparency.

**Q: Why does Django show 40+ CVEs after fixing?**  
A: CVEs are only removed from the DB when Execute Fixes runs successfully and confirms the installed version is ≥ the required fix. If the fix command failed, run it again and check the log.

**Q: The Remediation Advisor shows nothing.**  
A: Run a scan first. The advisor reads from the database — if the DB is empty, there is nothing to advise.

---

## 📄 License

MIT — free to use, modify, and distribute for education, research, and personal projects.

---

## 📬 Contact

Built by **yayekhle** — [github.com/yayekhle/SecureVision](https://github.com/yayekhle/SecureVision)

> If you use SecureVision in your academic project or thesis, a mention is appreciated.

---

<div align="center">

⭐ **Star this repo if it helped you** &nbsp;|&nbsp; 🐛 **Open an issue if something breaks**

[View on GitHub →](https://github.com/yayekhle/SecureVision)

</div>

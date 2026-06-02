<div align="center">

# 🔐 PyGoat Vulnerability Platform

**A professional DevSecOps vulnerability management platform for Python projects.**  
Multi-scanner, real-time dashboard, one-click auto-fix, MITRE ATT&CK mapping, and full remediation tracking.

![Python](https://img.shields.io/badge/Python-3.10+-3776ab?style=flat-square&logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.111-009688?style=flat-square&logo=fastapi&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-3-003b57?style=flat-square&logo=sqlite&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-22c55e?style=flat-square)
![Platform](https://img.shields.io/badge/Platform-Linux%20%7C%20Kali-000000?style=flat-square)

</div>

---

## 📌 Overview

PyGoat Vulnerability Platform is a full-stack security tool that scans Python projects for known CVEs using multiple scanners simultaneously, aggregates and deduplicates findings into a single database, and provides a dark-themed web UI to explore, track, and fix vulnerabilities — all with one click.

Built for:
- 🎓 Academic final-year projects (PFE / graduation projects)
- 🛡️ Cybersecurity labs and demonstrations
- 🔧 Real DevSecOps workflows on Python codebases

---

## ✨ Features

| Feature | Description |
|---|---|
| **Multi-Scanner Engine** | Runs pip-audit, Trivy, and Safety (via OSV.dev) simultaneously |
| **Smart Deduplication** | Same CVE found by multiple scanners counted only once |
| **One-Click Auto-Fix** | Installs patched versions via pip, updates `requirements.txt`, cleans DB |
| **Post-Fix Verification** | Read-only rescan confirms what's fixed vs still vulnerable |
| **MITRE ATT&CK Mapping** | Maps CVEs to ATT&CK tactics and techniques |
| **Remediation Tracking** | Per-package status tracking (Open / In-Progress / Fixed / Accepted Risk) |
| **SBOM Generation** | Software Bill of Materials via CycloneDX |
| **Risk Scoring** | CVSS-based package risk scores with visual ranking |
| **Export** | CSV, PDF, and fixed `requirements.txt` export |
| **LAN Accessible** | Serve to any device on the same network with zero config |
| **Dark Cyberpunk UI** | Responsive dashboard with Chart.js charts and real-time stats |

---

## 🖥️ Screenshots

> Dashboard — severity distribution, scanner coverage, top vulnerable packages

```
Critical: 7 | High: 19 | Medium: 31 | Low: 3 | Total CVEs: 60 | Packages: 5
```

> One-Click Fix — executes pip install, updates requirements.txt, removes fixed rows from DB

> Remediation Tracking — 100% progress bar when all packages are marked Fixed

---

## 🗂️ Project Structure

```
PyGoat-V4/
├── backend/
│   ├── app.py                    # FastAPI app entry point
│   ├── database.py               # SQLAlchemy models (Vulnerability, Package, ScanHistory, SBOM)
│   ├── requirements.txt          # Backend dependencies
│   ├── routes/
│   │   ├── vulnerabilities.py    # CVE list, stats, dashboard
│   │   ├── scanners.py           # Scan trigger endpoints (pip-audit, trivy, safety)
│   │   ├── remediation.py        # Remediation advisor, pip commands
│   │   ├── analytics.py          # Fix executor, tracking, MITRE, rescan
│   │   ├── sbom.py               # SBOM generation and export
│   │   └── features.py           # Feature flags
│   └── parsers/
│       ├── pip_audit_parser.py   # pip-audit JSON → DB
│       ├── trivy_parser.py       # Trivy JSON → DB
│       └── safety_sbom_parser.py # OSV API + Safety JSON → DB
├── frontend/
│   ├── index.html                # Single-page application shell
│   └── static/
│       ├── app.js                # All frontend logic and API calls
│       └── style.css             # Dark cyberpunk theme
├── reports/
│   ├── pip-audit/                # pip-audit JSON output files
│   ├── trivy/                    # Trivy JSON output files
│   ├── safety/                   # Safety JSON output files
│   └── sbom/                     # CycloneDX SBOM files
├── scripts/
│   ├── scan_all.sh               # Run all scanners in sequence
│   └── start_platform.sh         # Start backend + frontend
└── Makefile                      # Convenience targets
```

---

## ⚡ Quick Start

### Prerequisites

- Python 3.10+
- `pip` / `pip3`
- Optional (but recommended): `trivy` for OS-level CVE scanning

### 1. Clone and Install

```bash
git clone https://github.com/your-username/pygoat-vulnerability-platform.git
cd pygoat-vulnerability-platform/PyGoat-V4

make install
```

This creates a `.venv` virtual environment and installs all backend dependencies plus `pip-audit` and `safety`.

### 2. Start the Platform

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

### 3. Open in Browser

```
Local:  http://localhost:8080
LAN:    http://<your-ip>:8080
API:    http://localhost:8001/api/docs
```

---

## 🔍 Running Scans

### Via the UI

Go to the **Scanners** page, enter your project path (e.g. `/home/user/pygoat`), and click the scanner you want to run.

### Via the Makefile

```bash
make scan
```

### Via the API directly

```bash
# Run all scanners at once
curl -X POST "http://localhost:8001/scan/run?target_path=/home/user/pygoat"

# Run individual scanners
curl -X POST "http://localhost:8001/scan/pip-audit?target_path=/home/user/pygoat"
curl -X POST "http://localhost:8001/scan/safety?target_path=/home/user/pygoat"
curl -X POST "http://localhost:8001/scan/trivy?target_path=/home/user/pygoat"
```

> **Note:** `safety` uses the free OSV.dev API directly — no Safety API key required.

---

## 🔧 One-Click Fix

The **One-Click Fix** page (`/fix-script`) is the core remediation workflow:

1. Enter your project path in the input box (e.g. `/home/user/pygoat`)
2. Click **Dry Run** to preview what will be installed
3. Click **Execute Fixes** to:
   - Auto-detect your project's virtualenv (searches recursively for `pyvenv.cfg`)
   - Run `pip install <package>>=<best_fix_version> --upgrade` for each vulnerable package
   - Update `requirements.txt` with the new pinned versions
   - Delete fixed package rows from the database
4. Click **Rescan After Fix** to verify which packages are confirmed fixed vs still vulnerable (read-only — does not modify the database)

### How the best fix version is chosen

Trivy reports multiple fix versions as a comma-separated string (e.g. `"6.0.4, 5.2.13, 4.2.30"` for Django). The platform parses all candidates using `packaging.version.Version` and selects the **highest valid version** — so Django will always get `pip install 'django>=6.0.4'`.

---

## 🛡️ Scanner Setup

### pip-audit

```bash
pip install pip-audit
```

Scans `requirements.txt` against the OSV and PyPI Advisory databases.

### Safety (OSV.dev — no API key needed)

Built in — uses the free `https://api.osv.dev/v1/query` endpoint directly. No account or key required.

### Trivy

```bash
# Kali / Debian
sudo apt install trivy

# Or via install script
curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin
```

Trivy performs a full filesystem scan including OS packages and Python libraries with NVD CVSS scores.

### CycloneDX SBOM

```bash
pip install cyclonedx-bom
```

Used by the SBOM page to generate a Software Bill of Materials for your project.

---

## 📊 UI Pages

| Page | Description |
|---|---|
| **Dashboard** | Live CVE counts, severity donut chart, scanner bar chart, top vulnerable packages, recent CVEs |
| **Vulnerabilities** | Full CVE table with search, filter by severity/scanner, sortable columns, details modal |
| **Packages** | Package risk ranking, CVSS scores, vulnerability count, compare tool |
| **Remediation** | Per-package pip fix commands, CVE list, export fixed `requirements.txt` |
| **Compliance** | Compliance framework overview |
| **MITRE ATT&CK** | Maps CVEs to MITRE tactics and techniques |
| **One-Click Fix** | Automated fix executor with dry-run, execute, verify, and rescan |
| **Tracking** | Remediation progress tracker (Open / In-Progress / Fixed / Accepted Risk), 0–100% progress bar |
| **Scanners** | Scanner availability status, trigger individual scans |
| **SBOM** | Software Bill of Materials viewer and JSON/CSV export |
| **Reports** | List of raw scanner JSON report files |
| **History** | Scan history log with timestamps and vulnerability counts |

---

## 🔌 API Reference

All endpoints are available at `http://localhost:8001` and documented interactively at `http://localhost:8001/api/docs`.

### Vulnerabilities

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/vulnerabilities` | List CVEs with optional filters (`severity`, `scanner`, `package`, `search`, pagination) |
| `GET` | `/stats` | Aggregated severity counts |
| `GET` | `/dashboard/stats` | Full dashboard data (charts, top packages, recent CVEs) |
| `GET` | `/packages` | Package list with risk scores |
| `DELETE` | `/vulnerabilities/clear` | Clear all vulnerability data from DB |
| `POST` | `/vulnerabilities/dedup` | Remove duplicate rows from DB |

### Scanners

| Method | Endpoint | Description |
|---|---|---|
| `POST` | `/scan/pip-audit?target_path=...` | Run pip-audit on a project |
| `POST` | `/scan/safety?target_path=...` | Run Safety/OSV scan |
| `POST` | `/scan/trivy?target_path=...` | Run Trivy filesystem scan |
| `POST` | `/scan/run?target_path=...` | Run all scanners |
| `GET` | `/scanners/status` | Check which scanners are installed |
| `GET` | `/scan-history` | Historical scan records |
| `GET` | `/reports` | List saved report files |

### Remediation & Fix

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/remediation` | Per-package fix advice with pip commands |
| `GET` | `/remediation/pip-requirements` | Download fixed `requirements.txt` |
| `GET` | `/fix-script` | Fix plan data (packages, CVEs, best fix versions) |
| `GET` | `/fix-script/download` | Download the generated `.sh` fix script |
| `POST` | `/fix-script/execute?target_path=...&dry_run=false` | Execute fixes via pip |
| `POST` | `/fix-script/verify?target_path=...` | Verify installed versions vs required fixes |
| `POST` | `/fix-script/rescan?target_path=...` | Read-only post-fix verification (no DB writes) |

### Tracking & Analytics

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/tracking` | Remediation tracking status per package |
| `POST` | `/tracking/update?package=...&status=...` | Update a package's tracking status |
| `GET` | `/tracking/export/csv` | Export tracking data as CSV |
| `GET` | `/mitre` | MITRE ATT&CK mapping for known CVEs |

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
├── id              INTEGER  PRIMARY KEY
├── package_name    STRING   (e.g. "django")
├── current_version STRING   (e.g. "4.2")
├── vulnerability_id STRING  (e.g. "CVE-2025-64459")
├── severity        STRING   (critical / high / medium / low / unknown)
├── fixed_version   STRING   (e.g. "4.2.30")
├── scanner         STRING   (pip-audit / safety / trivy)
├── description     TEXT
├── cvss_score      FLOAT
└── published_date  STRING

packages
├── id         INTEGER  PRIMARY KEY
├── name       STRING
├── version    STRING
└── risk_score FLOAT

scan_history
├── id                    INTEGER  PRIMARY KEY
├── scanner               STRING
├── scan_date             DATETIME
├── vulnerabilities_found INTEGER
├── duration              FLOAT
└── status                STRING

sbom_components
├── id          INTEGER  PRIMARY KEY
├── name        STRING
├── version     STRING
├── purl        STRING
└── ...
```

---

## 🧠 Architecture

```
Browser (port 8080)
       │
       ▼
  index.html  ──►  app.js  ──►  style.css
       │
       │  REST API calls (auto-detects host)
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
       SQLite (pygoat_vuln.db)
              │
       ┌──────┴───────────────┐
       │                      │
  Parsers                  Direct API
  ├── pip_audit_parser.py   └── OSV.dev (safety)
  ├── trivy_parser.py
  └── safety_sbom_parser.py
```

The frontend auto-detects the backend URL:
```js
const API_BASE = `${window.location.protocol}//${window.location.hostname}:8001`;
```
No hardcoded IPs — works locally and over LAN with zero configuration.

---

## 🚀 LAN Deployment

No extra configuration needed. Because the backend binds to `0.0.0.0` and CORS is open, any device on the same network can access the platform:

```bash
# Find your IP
ip a | grep inet

# Access from another device
http://192.168.x.x:8080
```

---

## 🛠️ Makefile Targets

```bash
make install    # Create venv and install all dependencies
make start      # Start both backend and frontend
make backend    # Start backend API only (port 8001)
make frontend   # Start frontend only (port 8080)
make scan       # Run all security scanners
make clean      # Delete database and all report files
make help       # Show this help
```

---

## 🐛 Troubleshooting

| Problem | Solution |
|---|---|
| `API Offline` badge in UI | Make sure backend is running: `make backend` |
| No vulnerabilities shown | Run a scan first via Scanners page or `make scan` |
| Scanner not available | Install it: `pip install pip-audit`, `sudo apt install trivy` |
| Django fix command fails | The platform now parses all fix versions and picks the highest — ensure pip and the venv are correctly detected |
| Duplicate packages in Tracking | Clear DB with `DELETE /vulnerabilities/clear` and rescan |
| Port already in use | Change port in `backend/app.py` and `frontend/static/app.js` |
| Venv not detected | The platform searches recursively for `pyvenv.cfg` — ensure your venv is inside the project folder |

---

## 🧰 Tech Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.10+, FastAPI, Uvicorn |
| Database | SQLite 3, SQLAlchemy ORM |
| Frontend | Vanilla JS (ES2020), Chart.js |
| Styling | Custom CSS, JetBrains Mono, Rajdhani |
| Scanners | pip-audit, Trivy, Safety/OSV.dev, CycloneDX |
| Packaging | `packaging` library for version comparison |
| HTTP | `urllib.request` for OSV API calls |

---

## 📄 License

MIT — Free to use, modify, and distribute for education, research, and personal projects.

---

<div align="center">

Built with 🖤 for cybersecurity education and DevSecOps workflows.

</div>

---

## 📦 Dependencies

### Backend (`backend/requirements.txt`)

| Package | Purpose |
|---|---|
| `fastapi` | REST API framework |
| `uvicorn` | ASGI server |
| `sqlalchemy` | ORM and DB management |
| `packaging` | Version parsing and comparison |
| `requests` | HTTP client for OSV.dev API |
| `python-multipart` | File upload support |
| `reportlab` | PDF report generation |

### Scanners (installed separately)

| Tool | Install | Purpose |
|---|---|---|
| `pip-audit` | `pip install pip-audit` | Python CVE audit via PyPI/OSV |
| `trivy` | `sudo apt install trivy` | Full filesystem + OS CVE scan |
| `safety` | Built-in via OSV.dev API | No install needed |
| `cyclonedx-bom` | `pip install cyclonedx-bom` | SBOM generation |

---

## 🔄 Typical Workflow

```
1. Start the platform          →  make start
2. Run all scanners            →  Scanners page → Run All  (or make scan)
3. Review vulnerabilities      →  Vulnerabilities page (filter by severity)
4. Check remediation plan      →  Remediation Advisor page
5. Execute one-click fix       →  One-Click Fix → enter path → Execute Fixes
6. Verify fixes applied        →  One-Click Fix → Rescan After Fix
7. Update tracking status      →  Tracking page → mark packages Fixed
8. Export report               →  Reports page → Download PDF / CSV
```

---

## 🔐 Security Notes

- This platform is intended for **local or LAN use only**. Do not expose it to the public internet.
- CORS is set to `allow_origins=["*"]` — fine for a lab environment, restrict it for production.
- The SQLite database (`pygoat_vuln.db`) stores CVE data only — no credentials or secrets.
- The One-Click Fix runs `pip install` commands on your local system — always review the Dry Run output first.
- The `safety` scanner uses the public [OSV.dev](https://osv.dev) API — no data about your code is sent, only package names and versions.

---

## 🧪 Testing the Platform

To test with a known-vulnerable project like PyGoat:

```bash
# Clone PyGoat (the intentionally vulnerable Django app)
git clone https://github.com/adeyosemanputra/pygoat.git /home/user/pygoat-app

# Set up its old vulnerable dependencies
cd /home/user/pygoat-app
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt   # installs old vulnerable versions

# Now scan it from the platform
# Go to Scanners page, enter: /home/user/pygoat-app
# Run All Scanners — you should see dozens of CVEs
```

Expected results with the original PyGoat `requirements.txt`:
- Django 4.2 → 40+ CVEs (critical/high)
- Werkzeug 2.x → 7 CVEs
- Jinja2 3.1.x → 5 CVEs
- requests 2.28.x → 4 CVEs
- Flask 2.3.x → 1 CVE

---

## 📝 Changelog

### v4 (Current)
- ✅ One-Click Fix with venv auto-detection (deep recursive search)
- ✅ `requirements.txt` auto-update after fix
- ✅ Post-fix read-only rescan (no DB inflation on verify)
- ✅ Smart fix version parsing — comma-separated trivy versions handled correctly
- ✅ CVE deduplication across scanners (same CVE from safety + trivy counted once)
- ✅ Tracking page deduplication (no duplicate package rows)
- ✅ DB cleanup after successful fix (vulnerability rows removed automatically)
- ✅ MITRE ATT&CK mapping page
- ✅ PDF and CSV report export
- ✅ SBOM generation and viewer

### v3
- Multi-scanner support (pip-audit + trivy + safety)
- Dashboard with Chart.js visualizations
- Remediation advisor with per-package pip commands
- Scan history tracking

### v2
- FastAPI backend replacing Flask
- SQLite database with SQLAlchemy ORM
- Dark cyberpunk theme

### v1
- Basic pip-audit integration
- Simple vulnerability table

---

## 🤝 Contributing

Pull requests are welcome. For major changes, open an issue first to discuss what you'd like to change.

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-feature`
3. Commit your changes: `git commit -m 'Add my feature'`
4. Push to the branch: `git push origin feature/my-feature`
5. Open a Pull Request

---

## ❓ FAQ

**Q: Does this work on Windows?**  
A: The backend and frontend work on Windows, but Trivy and some shell scripts are Linux-native. Recommended environment is Linux (Kali, Ubuntu, Debian).

**Q: Do I need an internet connection?**  
A: Yes, for scanning — pip-audit and safety query OSV.dev, and trivy downloads its vulnerability database on first run. After that, trivy can work offline with a cached DB.

**Q: Can I scan any Python project, not just PyGoat?**  
A: Yes. Enter any project path that has a `requirements.txt` and optionally a virtualenv. The platform will find the venv automatically.

**Q: Why does the CVE count change after running multiple scans?**  
A: The same CVE can be found by multiple scanners. The platform deduplicates by CVE ID in the Remediation Advisor and analytics views. Raw counts per scanner are shown separately.

**Q: Why is Django showing 40+ CVEs even after fixing?**  
A: Django 4.2 has many CVEs fixed across different minor versions (4.2.1, 4.2.15, 4.2.30). The platform picks the highest fix version (currently `6.0.4`) and runs `pip install 'django>=6.0.4'`. After executing the fix and clicking Rescan, the rows for Django should be cleared from the DB.

**Q: The Remediation Advisor shows nothing — what's wrong?**  
A: Make sure you've run at least one scan first. Go to the Scanners page, enter your project path, and click Run All Scanners.

---

## 📬 Contact

Built by **shad0w** — for academic, research, and DevSecOps use.

> If you use this platform in your academic project or thesis, a mention is appreciated.

---

<div align="center">

⭐ Star this repo if it helped you &nbsp;|&nbsp; 🐛 Open an issue if something breaks

</div>

"""
Analytics routes:
1. MITRE ATT&CK Mapping  — maps CVEs to ATT&CK tactics/techniques
2. One-Click Fix Script  — generates script, executes it, verifies results
3. Remediation Tracking  — auto-updates when fixes are applied
"""
import json, os, subprocess, sys, logging
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, Query
from fastapi.responses import Response
from sqlalchemy.orm import Session
from sqlalchemy import func, case
from backend.database import get_db, Vulnerability, Package

router = APIRouter()
logger = logging.getLogger(__name__)

# ── Tracking store ────────────────────────────────────────────────────────────
TRACKING_FILE = os.path.join(
    os.path.dirname(__file__), "..", "..", "remediation_tracking.json"
)

def _load_tracking() -> dict:
    try:
        with open(TRACKING_FILE) as f:
            return json.load(f)
    except Exception:
        return {}

def _save_tracking(data: dict):
    with open(TRACKING_FILE, "w") as f:
        json.dump(data, f, indent=2)


# ════════════════════════════════════════════════════════════
# 1. MITRE ATT&CK Mapping
# ════════════════════════════════════════════════════════════

MITRE_RULES = [
    (["remote code execution","rce","arbitrary code","code execution","deserialization"],
     "Execution", "T1059", "Command and Scripting Interpreter"),
    (["template injection","server-side template"],
     "Execution", "T1059.007", "JavaScript/Python Template Injection"),
    (["sql injection"],
     "Initial Access", "T1190", "Exploit Public-Facing Application"),
    (["authentication bypass","unauthenticated","login bypass","auth bypass"],
     "Initial Access", "T1190", "Exploit Public-Facing Application"),
    (["path traversal","directory traversal","lfi","rfi","file inclusion"],
     "Initial Access", "T1190", "Exploit Public-Facing Application"),
    (["ssrf","server-side request forgery"],
     "Initial Access", "T1190", "Exploit Public-Facing Application"),
    (["xxe","xml external entity"],
     "Initial Access", "T1190", "Exploit Public-Facing Application"),
    (["open redirect","redirect"],
     "Defense Evasion", "T1036", "Masquerading"),
    (["log injection"],
     "Defense Evasion", "T1565.001", "Stored Data Manipulation"),
    (["credential","password","brute force","enumerat","timing attack"],
     "Credential Access", "T1110", "Brute Force"),
    (["information disclosure","sensitive data","header leak","proxy-authorization"],
     "Credential Access", "T1552", "Unsecured Credentials"),
    (["privilege escalation","privilege","root","admin"],
     "Privilege Escalation", "T1068", "Exploitation for Privilege Escalation"),
    (["denial of service","dos","resource consumption","redos","memory exhaustion"],
     "Impact", "T1499", "Endpoint Denial of Service"),
    (["buffer overflow","heap overflow","memory corruption","use-after-free"],
     "Impact", "T1499.004", "Application or System Exploitation"),
    (["xss","cross-site scripting","csrf","cross-site request forgery"],
     "Collection", "T1185", "Browser Session Hijacking"),
]

TACTIC_COLORS = {
    "Initial Access":       "#ff2d55",
    "Execution":            "#ff6b35",
    "Privilege Escalation": "#fbbf24",
    "Defense Evasion":      "#818cf8",
    "Credential Access":    "#f97316",
    "Discovery":            "#06d6a0",
    "Collection":           "#0ea5e9",
    "Impact":               "#a78bfa",
}

def _map_to_mitre(description: str, vuln_id: str):
    combined = (description + " " + vuln_id).lower()
    for keywords, tactic, tech_id, tech_name in MITRE_RULES:
        for kw in keywords:
            if kw in combined:
                return tactic, tech_id, tech_name
    return "Initial Access", "T1190", "Exploit Public-Facing Application"


@router.get("/mitre")
def get_mitre_mapping(db: Session = Depends(get_db)):
    vulns = db.query(Vulnerability).all()
    if not vulns:
        return {"status": "no_data",
                "message": "No vulnerabilities — run a scan first.",
                "tactics": [], "mappings": []}

    sev_rank = {"critical":4,"high":3,"medium":2,"low":1,"unknown":0}
    tactic_groups: dict[str, dict] = {}
    mappings = []

    for v in vulns:
        tactic, tech_id, tech_name = _map_to_mitre(v.description or "", v.vulnerability_id)
        mappings.append({
            "vulnerability_id": v.vulnerability_id,
            "package_name":     v.package_name,
            "severity":         v.severity,
            "cvss_score":       v.cvss_score,
            "tactic":           tactic,
            "technique_id":     tech_id,
            "technique_name":   tech_name,
            "mitre_url": f"https://attack.mitre.org/techniques/{tech_id.replace('.','/')}",
        })
        if tactic not in tactic_groups:
            tactic_groups[tactic] = {
                "tactic": tactic, "count": 0,
                "color": TACTIC_COLORS.get(tactic, "#6b8aaa"),
                "techniques": {},
            }
        tactic_groups[tactic]["count"] += 1
        t   = tactic_groups[tactic]["techniques"]
        key = f"{tech_id} {tech_name}"
        t[key] = t.get(key, 0) + 1

    tactics = sorted(tactic_groups.values(), key=lambda x: x["count"], reverse=True)
    total   = len(vulns)

    # Build per-tactic severity_breakdown and top_cves (same shape as /compliance)
    tactic_vulns: dict[str, list] = {t["tactic"]: [] for t in tactics}
    for m in mappings:
        if m["tactic"] in tactic_vulns:
            tactic_vulns[m["tactic"]].append(m)

    for t in tactics:
        t["techniques"] = [
            {"id_name": k, "count": v}
            for k, v in sorted(t["techniques"].items(), key=lambda x: -x[1])
        ]
        tv = tactic_vulns.get(t["tactic"], [])
        sev_counts: dict[str, int] = {}
        for m in tv:
            sev_counts[m["severity"]] = sev_counts.get(m["severity"], 0) + 1
        t["severity_breakdown"] = sev_counts
        t["percentage"] = round(t["count"] / total * 100, 1) if total else 0
        t["top_cves"] = sorted(
            [{"vulnerability_id": m["vulnerability_id"], "severity": m["severity"], "cvss_score": m["cvss_score"] or 0}
             for m in tv],
            key=lambda x: x["cvss_score"], reverse=True
        )[:3]

    mappings.sort(
        key=lambda x: (sev_rank.get(x["severity"],0), x["cvss_score"] or 0),
        reverse=True,
    )
    return {"status":"success","total":total,"tactics":tactics,"mappings":mappings}


# ════════════════════════════════════════════════════════════
# 2. One-Click Fix Script — generate, execute, verify
# ════════════════════════════════════════════════════════════

def _build_package_plan(db: Session) -> list:
    """Returns sorted list of packages with fix info."""
    from packaging.version import Version, InvalidVersion

    vulns     = db.query(Vulnerability).all()
    sev_rank  = {"critical":4,"high":3,"medium":2,"low":1,"unknown":0}
    by_pkg: dict[str, dict] = {}

    for v in vulns:
        p = v.package_name
        if p not in by_pkg:
            by_pkg[p] = {
                "package":         p,
                "current_version": v.current_version,
                "worst_severity":  "unknown",
                "worst_rank":      0,
                "fix_versions":    set(),
                "cve_ids":         set(),
                "total_cves":      0,
            }
        rank = sev_rank.get(v.severity, 0)
        if rank > by_pkg[p]["worst_rank"]:
            by_pkg[p]["worst_rank"]     = rank
            by_pkg[p]["worst_severity"] = v.severity
        # Fixed version may be comma-separated (e.g. trivy: "6.0.4, 5.2.13, 4.2.30")
        if v.fixed_version and v.fixed_version not in ("N/A", "", "none"):
            for raw in v.fixed_version.split(","):
                raw = raw.strip()
                if raw and raw != "N/A":
                    by_pkg[p]["fix_versions"].add(raw)
        # Deduplicate CVE IDs across scanners for accurate count
        by_pkg[p]["cve_ids"].add(v.vulnerability_id)
        by_pkg[p]["total_cves"] = len(by_pkg[p]["cve_ids"])  # real deduplicated count

    result = []
    for p in sorted(by_pkg.values(), key=lambda x: x["worst_rank"], reverse=True):
        # Sort fix versions properly using packaging.version
        parsed = []
        for fv in p["fix_versions"]:
            try:
                parsed.append((Version(fv), fv))
            except InvalidVersion:
                pass
        parsed.sort(reverse=True)
        best_fix = parsed[0][1] if parsed else None
        result.append({
            "package":         p["package"],
            "current_version": p["current_version"],
            "best_fix":        best_fix,
            "worst_severity":  p["worst_severity"],
            "total_cves":      p["total_cves"],
            "cve_ids":         list(p["cve_ids"])[:8],
            "fixable":         best_fix is not None,
        })
    return result


def _find_python(target_path: str) -> str:
    """
    Find the pip executable for the target project.
    Search order:
      1. Standard venv names at root level (.venv, venv, env, .env)
      2. Deep recursive walk — find ANY pyvenv.cfg inside the tree (handles
         nested venvs like pygoat/env/ or pygoat/.venv/ at any depth)
      3. System pip3 / pip fallback
    """
    root = os.path.abspath(target_path)

    # 1. Quick check at known root-level names
    for name in (".venv", "venv", "env", ".env"):
        p = os.path.join(root, name, "bin", "pip")
        if os.path.isfile(p) and os.access(p, os.X_OK):
            return p

    # 2. Deep walk: find pyvenv.cfg files (they mark any virtualenv)
    for dirpath, dirnames, filenames in os.walk(root):
        if "pyvenv.cfg" in filenames:
            pip_path = os.path.join(dirpath, "bin", "pip")
            if os.path.isfile(pip_path) and os.access(pip_path, os.X_OK):
                logger.info(f"Found venv pip via deep-walk: {pip_path}")
                return pip_path
        # Don't descend into the venv's lib/ trees — too slow
        dirnames[:] = [
            d for d in dirnames
            if d not in {"lib", "lib64", "__pycache__", ".git", "node_modules"}
        ]

    # 3. System fallback
    for sys_pip in ("pip3", "pip"):
        try:
            r = subprocess.run(["which", sys_pip], capture_output=True, text=True)
            if r.returncode == 0 and r.stdout.strip():
                return sys_pip
        except Exception:
            pass
    return "pip"


def _find_requirements(target_path: str) -> str | None:
    """Return the first requirements.txt found inside target_path (recursive)."""
    root = os.path.abspath(target_path)
    # Check common locations first
    for rel in ("requirements.txt", "requirements/base.txt", "requirements/common.txt"):
        p = os.path.join(root, rel)
        if os.path.isfile(p):
            return p
    # Deep walk fallback
    for dirpath, dirnames, filenames in os.walk(root):
        if "requirements.txt" in filenames:
            return os.path.join(dirpath, "requirements.txt")
        dirnames[:] = [d for d in dirnames if d not in {".git", "node_modules", "__pycache__"}]
    return None


def _update_requirements_txt(req_file: str, upgrades: dict[str, str]) -> list[str]:
    """
    Rewrite requirements.txt so every package in `upgrades` is pinned to its
    new version. Returns list of changes made (for logging).
    upgrades = {package_name_lower: new_version}
    """
    if not upgrades or not os.path.isfile(req_file):
        return []

    import re
    changes = []
    new_lines = []
    with open(req_file) as f:
        for line in f:
            stripped = line.strip()
            # Skip comments and blank lines
            if not stripped or stripped.startswith("#"):
                new_lines.append(line)
                continue
            # Parse package name from line like "Django==4.2" or "Django>=4.0" or "Django"
            m = re.match(r'^([A-Za-z0-9_.\-]+)', stripped)
            if m:
                pkg = m.group(1).lower().replace("-", "_").replace(".", "_")
                # also try with original casing
                pkg_orig = m.group(1)
                key = next(
                    (k for k in upgrades if k.lower().replace("-","_").replace(".","_") == pkg),
                    None
                )
                if key:
                    new_ver = upgrades[key]
                    new_line = f"{pkg_orig}>={new_ver}\n"
                    changes.append(f"  {stripped}  →  {pkg_orig}>={new_ver}")
                    new_lines.append(new_line)
                    continue
            new_lines.append(line)

    with open(req_file, "w") as f:
        f.writelines(new_lines)

    return changes


def _get_installed_version(pip_bin: str, package: str) -> str | None:
    """Get currently installed version of a package."""
    try:
        r = subprocess.run(
            [pip_bin, "show", package],
            capture_output=True, text=True, timeout=15,
        )
        for line in r.stdout.splitlines():
            if line.startswith("Version:"):
                return line.split(":", 1)[1].strip()
    except Exception:
        pass
    return None


@router.get("/fix-script")
def get_fix_script_data(db: Session = Depends(get_db)):
    """Returns structured data and the generated shell script."""
    packages = _build_package_plan(db)
    if not packages:
        return {"status":"no_data","packages":[],"script":"# No vulnerabilities found"}

    fixable    = [p for p in packages if p["fixable"]]
    no_fix     = [p for p in packages if not p["fixable"]]
    critical_n = sum(1 for p in fixable if p["worst_severity"] == "critical")

    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines = [
        "#!/usr/bin/env bash",
        "# ═══════════════════════════════════════════════════════════",
        "# SecureVision One-Click Fix Script",
        f"# Generated: {now}",
        f"# Packages to fix: {len(fixable)}",
        f"# Total CVEs resolved: {sum(p['total_cves'] for p in fixable)}",
        "# ═══════════════════════════════════════════════════════════",
        "",
        'set -e',
        'RED="\\033[0;31m"; GREEN="\\033[0;32m"; YELLOW="\\033[1;33m"',
        'CYAN="\\033[0;36m"; BOLD="\\033[1m"; NC="\\033[0m"',
        "",
        'echo -e "${CYAN}${BOLD}SecureVision — Applying Security Fixes${NC}"',
        f'echo "Fixing {len(fixable)} vulnerable packages..."',
        'echo ""',
        "",
    ]

    for sev in ["critical","high","medium","low","unknown"]:
        grp = [p for p in fixable if p["worst_severity"] == sev]
        if not grp:
            continue
        lines.append(f'echo -e "${{CYAN}}[{sev.upper()}]${{NC}} {len(grp)} package(s)..."')
        for p in grp:
            cve_str = ", ".join(list(p["cve_ids"])[:3])
            if len(p["cve_ids"]) > 3:
                cve_str += f" +{len(p['cve_ids'])-3} more"
            lines += [
                f'echo -e "  → {p["package"]} {p["current_version"]} → {p["best_fix"]}  # {cve_str}"',
                f'pip install "{p["package"]}>={p["best_fix"]}" --upgrade --quiet && \\',
                f'  echo -e "  ${{GREEN}}✓ {p["package"]} upgraded${{NC}}" || \\',
                f'  echo -e "  ${{RED}}✗ {p["package"]} failed${{NC}}"',
                "",
            ]

    if no_fix:
        lines += [
            "",
            f'echo -e "${{YELLOW}}⚠  {len(no_fix)} package(s) have no published fix yet:${{NC}}"',
        ]
        for p in no_fix:
            lines.append(f'echo "  - {p["package"]} {p["current_version"]} ({p["total_cves"]} CVEs)"')

    lines += [
        "",
        'echo ""',
        'echo -e "${GREEN}${BOLD}✓ Done! Re-run a scan to confirm all vulnerabilities resolved.${NC}"',
    ]

    return {
        "status":   "success",
        "total":    len(packages),
        "fixable":  len(fixable),
        "no_fix":   len(no_fix),
        "critical": critical_n,
        "packages": packages,
        "script":   "\n".join(lines),
    }


@router.get("/fix-script/download")
def download_fix_script(db: Session = Depends(get_db)):
    data     = get_fix_script_data(db=db)
    script   = data.get("script", "# No data")
    filename = f"securevision_fix_{datetime.now().strftime('%Y%m%d_%H%M%S')}.sh"
    return Response(
        content=script, media_type="text/x-sh",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post("/fix-script/execute")
def execute_fixes(
    target_path: str = Query(..., description="Absolute path to the project to fix"),
    dry_run: bool    = Query(False, description="If true, only show what would be done"),
    db: Session      = Depends(get_db),
):
    """
    Actually runs pip install for each fixable package.
    Checks installed version before and after.
    Auto-updates remediation tracking to 'fixed' or 'in-progress'.
    Returns per-package result with old version, new version, and success status.
    """
    abs_path = os.path.abspath(os.path.expanduser(target_path.strip()))
    if not os.path.isdir(abs_path):
        return {"status": "error", "message": f"Directory not found: {abs_path}"}

    pip_bin  = _find_python(abs_path)
    packages = _build_package_plan(db)
    fixable  = [p for p in packages if p["fixable"]]
    tracking = _load_tracking()

    if not fixable:
        return {
            "status":   "no_fixes",
            "message":  "No packages with available fix versions found in the database.",
            "results":  [],
        }

    results = []
    log_lines = [
        f"{'[DRY RUN] ' if dry_run else ''}SecureVision Fix Executor",
        f"Target: {abs_path}",
        f"pip binary: {pip_bin}",
        f"Packages to fix: {len(fixable)}",
        "─" * 50,
        "",
    ]

    for pkg in fixable:
        name     = pkg["package"]
        best_fix = pkg["best_fix"]
        result   = {
            "package":         name,
            "worst_severity":  pkg["worst_severity"],
            "total_cves":      pkg["total_cves"],
            "cve_ids":         pkg["cve_ids"],
            "target_version":  best_fix,
            "version_before":  None,
            "version_after":   None,
            "success":         False,
            "already_fixed":   False,
            "error":           None,
            "dry_run":         dry_run,
        }

        # Check version before
        v_before = _get_installed_version(pip_bin, name)
        result["version_before"] = v_before

        # Check if already at or above fix version
        if v_before:
            try:
                from packaging.version import Version
                if Version(v_before) >= Version(best_fix):
                    result["success"]       = True
                    result["already_fixed"] = True
                    result["version_after"] = v_before
                    log_lines.append(f"✓ {name}: already at {v_before} (>= {best_fix}) — skipped")
                    _auto_update_tracking(tracking, name, "fixed",
                                          f"Already at {v_before} >= {best_fix}")
                    # Already fixed — remove stale vuln rows from DB
                    deleted = db.query(Vulnerability).filter(Vulnerability.package_name == name).delete()
                    db.commit()
                    if deleted:
                        log_lines.append(f"  DB: removed {deleted} stale vulnerability rows for {name}")
                    results.append(result)
                    continue
            except Exception:
                pass  # packaging not available — continue with install

        if dry_run:
            result["success"] = True
            log_lines.append(f"[DRY RUN] would run: {pip_bin} install \"{name}>={best_fix}\" --upgrade")
            results.append(result)
            continue

        # Run pip install
        log_lines.append(f"Installing {name}>={best_fix}...")
        try:
            proc = subprocess.run(
                [pip_bin, "install", f"{name}>={best_fix}", "--upgrade", "--quiet"],
                capture_output=True, text=True, timeout=120,
            )
            if proc.returncode == 0:
                v_after = _get_installed_version(pip_bin, name)
                result["version_after"] = v_after
                result["success"]       = True
                log_lines.append(f"  ✓ {name}: {v_before or '?'} → {v_after or best_fix}")
                _auto_update_tracking(tracking, name, "fixed",
                                      f"Upgraded {v_before} → {v_after} on {datetime.now().strftime('%Y-%m-%d %H:%M')}")
                # Remove vulnerability rows from DB — package is now fixed
                deleted = db.query(Vulnerability).filter(Vulnerability.package_name == name).delete()
                db.commit()
                log_lines.append(f"    DB: removed {deleted} vulnerability rows for {name}")
            else:
                result["error"] = proc.stderr.strip()[:300] or proc.stdout.strip()[:300]
                log_lines.append(f"  ✗ {name}: FAILED — {result['error'][:120]}")
                _auto_update_tracking(tracking, name, "in-progress",
                                      f"Install failed: {result['error'][:100]}")
        except subprocess.TimeoutExpired:
            result["error"] = "pip install timed out after 120s"
            log_lines.append(f"  ✗ {name}: timed out")
            _auto_update_tracking(tracking, name, "in-progress", "Install timed out")
        except Exception as e:
            result["error"] = str(e)
            log_lines.append(f"  ✗ {name}: {e}")
            _auto_update_tracking(tracking, name, "in-progress", str(e)[:100])

        results.append(result)

    _save_tracking(tracking)

    succeeded = sum(1 for r in results if r["success"] and not r["dry_run"])
    failed    = sum(1 for r in results if not r["success"] and not r["dry_run"])
    skipped   = sum(1 for r in results if r.get("already_fixed"))

    # ── Update requirements.txt with actually-installed new versions ──────────
    req_changes: list[str] = []
    if not dry_run and (succeeded > 0 or skipped > 0):
        req_file = _find_requirements(abs_path)
        if req_file:
            upgrades: dict[str, str] = {}
            for r in results:
                if r["success"] and r.get("version_after"):
                    upgrades[r["package"]] = r["version_after"]
            req_changes = _update_requirements_txt(req_file, upgrades)
            if req_changes:
                log_lines.append(f"\n✓ Updated requirements.txt ({req_file}):")
                log_lines.extend(req_changes)
            else:
                log_lines.append(f"\n(requirements.txt: no matching pinned entries found at {req_file})")
        else:
            log_lines.append("\n⚠ Could not find requirements.txt to update — versions installed in venv only.")

    log_lines += [
        "",
        "─" * 50,
        f"{'[DRY RUN] ' if dry_run else ''}Results: {succeeded} succeeded, {failed} failed, {skipped} already fixed",
        "Tracking auto-updated. Run a new scan to verify CVE counts dropped.",
    ]

    return {
        "status":      "completed",
        "dry_run":     dry_run,
        "target":      abs_path,
        "pip_bin":     pip_bin,
        "total":       len(results),
        "succeeded":   succeeded,
        "failed":      failed,
        "skipped":     skipped,
        "results":     results,
        "req_changes": req_changes,
        "log":         "\n".join(log_lines),
    }


@router.post("/fix-script/verify")
def verify_fixes(
    target_path: str = Query(..., description="Absolute path to the project"),
    db: Session      = Depends(get_db),
):
    """
    Checks installed versions of all vulnerable packages without installing anything.
    Returns which packages are already at or above the required fix version.
    Auto-updates tracking status based on current installed state.
    """
    abs_path = os.path.abspath(os.path.expanduser(target_path.strip()))
    if not os.path.isdir(abs_path):
        return {"status": "error", "message": f"Directory not found: {abs_path}"}

    pip_bin  = _find_python(abs_path)
    packages = _build_package_plan(db)
    tracking = _load_tracking()
    results  = []

    for pkg in packages:
        name     = pkg["package"]
        best_fix = pkg["best_fix"]

        installed = _get_installed_version(pip_bin, name)
        is_fixed  = False

        if installed and best_fix:
            try:
                from packaging.version import Version
                is_fixed = Version(installed) >= Version(best_fix)
            except Exception:
                is_fixed = installed == best_fix

        result = {
            "package":          name,
            "required_version": best_fix,
            "installed_version": installed,
            "is_fixed":         is_fixed,
            "has_fix_available": best_fix is not None,
            "worst_severity":   pkg["worst_severity"],
            "total_cves":       pkg["total_cves"],
        }

        # Auto-update tracking based on real installed state
        if is_fixed:
            _auto_update_tracking(tracking, name, "fixed",
                                  f"Verified: {installed} >= {best_fix}")
        elif installed and best_fix:
            current_status = tracking.get(name, {}).get("status", "open")
            if current_status == "fixed":
                # Was marked fixed but verification says otherwise
                _auto_update_tracking(tracking, name, "open",
                                      f"Verification failed: {installed} < {best_fix}")

        results.append(result)

    _save_tracking(tracking)

    fixed_count = sum(1 for r in results if r["is_fixed"])
    return {
        "status":       "success",
        "target":       abs_path,
        "pip_bin":      pip_bin,
        "total":        len(results),
        "verified_fixed": fixed_count,
        "still_vulnerable": len(results) - fixed_count,
        "results":      results,
    }


def _auto_update_tracking(tracking: dict, package: str, status: str, note: str):
    """Update tracking in-memory (caller must call _save_tracking)."""
    existing_note = tracking.get(package, {}).get("notes", "")
    tracking[package] = {
        "status":  status,
        "notes":   note[:300],
        "updated": datetime.now(timezone.utc).isoformat(),
    }


# ════════════════════════════════════════════════════════════
# 3. Remediation Tracking
# ════════════════════════════════════════════════════════════

VALID_STATUSES = {"open", "in-progress", "fixed", "accepted"}


@router.get("/tracking")
def get_tracking(db: Session = Depends(get_db)):
    # Deduplicate Package table by name — keep highest risk_score row per name
    all_pkgs = db.query(Package).order_by(Package.risk_score.desc()).all()
    seen: dict[str, Package] = {}
    for pkg in all_pkgs:
        if pkg.name not in seen:
            seen[pkg.name] = pkg
    packages = list(seen.values())
    tracking = _load_tracking()
    items    = []

    for pkg in packages:
        vuln_count = db.query(Vulnerability).filter(
            Vulnerability.package_name == pkg.name
        ).count()

        worst = (
            db.query(Vulnerability.severity)
            .filter(Vulnerability.package_name == pkg.name)
            .order_by(
                case(
                    (Vulnerability.severity=="critical", 4),
                    (Vulnerability.severity=="high",     3),
                    (Vulnerability.severity=="medium",   2),
                    (Vulnerability.severity=="low",      1),
                    else_=0
                ).desc()
            )
            .first()
        )

        # Get best fix version — parse comma-separated strings, pick highest
        from packaging.version import Version, InvalidVersion
        fix_rows = (
            db.query(Vulnerability.fixed_version)
            .filter(
                Vulnerability.package_name == pkg.name,
                Vulnerability.fixed_version != "N/A",
                Vulnerability.fixed_version != "",
            )
            .all()
        )
        all_fix_candidates = []
        for (fv,) in fix_rows:
            if not fv:
                continue
            for part in fv.split(","):
                part = part.strip()
                if part and part != "N/A":
                    try:
                        all_fix_candidates.append((Version(part), part))
                    except InvalidVersion:
                        pass
        all_fix_candidates.sort(reverse=True)
        best_fix_str = all_fix_candidates[0][1] if all_fix_candidates else None

        # Deduplicate CVE count across scanners
        unique_cves = db.query(Vulnerability.vulnerability_id).filter(
            Vulnerability.package_name == pkg.name
        ).distinct().count()

        t = tracking.get(pkg.name, {"status":"open","notes":"","updated":""})
        items.append({
            "package":        pkg.name,
            "version":        pkg.version,
            "vuln_count":     unique_cves,
            "worst_severity": worst[0] if worst else "unknown",
            "fix_available":  best_fix_str,
            "risk_score":     pkg.risk_score,
            "status":         t.get("status","open"),
            "notes":          t.get("notes",""),
            "updated":        t.get("updated",""),
        })

    total    = len(items)
    fixed    = sum(1 for i in items if i["status"] == "fixed")
    in_prog  = sum(1 for i in items if i["status"] == "in-progress")
    accepted = sum(1 for i in items if i["status"] == "accepted")

    return {
        "status":      "success",
        "total":       total,
        "fixed":       fixed,
        "in_progress": in_prog,
        "accepted":    accepted,
        "open":        total - fixed - in_prog - accepted,
        "pct_done":    round((fixed + accepted) / total * 100, 1) if total else 0,
        "items":       items,
    }


@router.post("/tracking/update")
def update_tracking(
    package: str = Query(...),
    status:  str = Query(...),
    notes:   str = Query(""),
    db: Session  = Depends(get_db),
):
    if status not in VALID_STATUSES:
        return {"status":"error","message":f"Invalid status. Use: {VALID_STATUSES}"}
    tracking = _load_tracking()
    tracking[package] = {
        "status":  status,
        "notes":   notes[:300],
        "updated": datetime.now(timezone.utc).isoformat(),
    }
    _save_tracking(tracking)
    return {"status":"success","package":package,"new_status":status}


@router.get("/tracking/export/csv")
def export_tracking_csv(db: Session = Depends(get_db)):
    data  = get_tracking(db=db)
    lines = ["package,version,vuln_count,severity,fix_available,status,notes,updated"]
    for i in data["items"]:
        lines.append(
            f'"{i["package"]}","{i["version"]}",{i["vuln_count"]},'
            f'"{i["worst_severity"]}","{i["fix_available"] or "N/A"}",'
            f'"{i["status"]}","{i["notes"]}","{i["updated"]}"'
        )
    return Response(
        content="\n".join(lines), media_type="text/csv",
        headers={"Content-Disposition":'attachment; filename="remediation_tracking.csv"'},
    )


@router.post("/fix-script/rescan")
def rescan_after_fix(
    target_path: str = Query(..., description="Absolute path to the project to rescan"),
    db: Session      = Depends(get_db),
):
    """
    Check installed versions against required fix versions WITHOUT writing to DB.
    Reports which packages are confirmed fixed and counts remaining unique CVEs in DB.
    """
    from packaging.version import Version, InvalidVersion
    from backend.routes.scanners import _check_tool

    abs_path = os.path.abspath(os.path.expanduser(target_path.strip()))
    if not os.path.isdir(abs_path):
        return {"status": "error", "message": f"Directory not found: {abs_path}"}

    pip_bin  = _find_python(abs_path)
    packages = _build_package_plan(db)

    # ── Step 1: Check which packages are now fixed (by installed version) ──────
    confirmed_fixed = []
    still_vulnerable = []

    for pkg in packages:
        name     = pkg["package"]
        best_fix = pkg["best_fix"]
        if not best_fix:
            still_vulnerable.append({"package": name, "reason": "no fix available"})
            continue
        installed = _get_installed_version(pip_bin, name)
        if not installed:
            still_vulnerable.append({"package": name, "reason": "not found in venv"})
            continue
        try:
            if Version(installed) >= Version(best_fix):
                confirmed_fixed.append(f"{name} ({installed} >= {best_fix})")
            else:
                still_vulnerable.append({
                    "package": name,
                    "installed": installed,
                    "required": best_fix,
                })
        except InvalidVersion:
            still_vulnerable.append({"package": name, "reason": f"bad version string: {best_fix}"})

    # ── Step 2: Count unique CVEs remaining in DB (deduplicated by CVE ID) ─────
    all_vulns = db.query(Vulnerability).all()
    unique_cves: set[str] = set()
    pkg_still_vuln: set[str] = set()
    for v in all_vulns:
        unique_cves.add(v.vulnerability_id)
        pkg_still_vuln.add(v.package_name)

    # Per-scanner breakdown (raw rows, not deduplicated)
    from sqlalchemy import func
    scanner_counts = {}
    for row in db.query(Vulnerability.scanner, func.count()).group_by(Vulnerability.scanner).all():
        scanner_counts[row[0]] = row[1]

    return {
        "status":                "completed",
        "target":                abs_path,
        "pip_bin":               pip_bin,
        "confirmed_fixed":       confirmed_fixed,
        "still_vulnerable":      still_vulnerable,
        "unique_cves_remaining": len(unique_cves),
        "packages_still_vuln":   len(pkg_still_vuln),
        "scanner_row_counts":    scanner_counts,
        "note":                  "No data was written to DB. This is a read-only verification.",
    }

    return {
        "status":               "completed",
        "target":               abs_path,
        "packages_cleared":     cleared,
        "total_remaining_vulns": total_new,
        "scan_results":         scan_results,
    }

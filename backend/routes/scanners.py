import subprocess, json, time, os, logging
from datetime import datetime
from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from backend.database import get_db, ScanHistory
from backend.parsers.pip_audit_parser import parse_pip_audit_json
from backend.parsers.safety_sbom_parser import parse_safety_via_osv, parse_sbom
from backend.parsers.trivy_parser import parse_trivy

logger = logging.getLogger(__name__)
router = APIRouter()

REPORTS_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "reports")
)


def _check_tool(name: str) -> bool:
    return subprocess.run(["which", name], capture_output=True).returncode == 0


def _resolve_target(target_path: str | None) -> tuple[str | None, str | None]:
    if not target_path:
        return None, "No target_path provided. Example: /home/user/pygoat"
    path = os.path.abspath(os.path.expanduser(target_path.strip()))
    if not os.path.isdir(path):
        return None, f"Directory not found: {path}"
    return path, None


def _find_requirements(project_dir: str) -> str | None:
    for candidate in [
        os.path.join(project_dir, "requirements.txt"),
        os.path.join(project_dir, "requirements", "base.txt"),
        os.path.join(project_dir, "requirements", "common.txt"),
    ]:
        if os.path.isfile(candidate):
            return candidate
    return None


# ── Status & Reports ──────────────────────────────────────────────────────────

@router.get("/scanners/status")
def get_scanner_status():
    return {
        "scanners": [
            {"name": "pip-audit", "available": _check_tool("pip-audit"),
             "status": "ready" if _check_tool("pip-audit") else "not_installed"},
            {"name": "trivy",     "available": _check_tool("trivy"),
             "status": "ready" if _check_tool("trivy") else "not_installed"},
            {"name": "safety (OSV)", "available": True,
             "status": "ready",
             "note": "Uses OSV.dev API directly — no API key required"},
            {"name": "cyclonedx-py", "available": _check_tool("cyclonedx-py"),
             "status": "ready" if _check_tool("cyclonedx-py") else "not_installed"},
        ]
    }


@router.get("/reports")
def list_reports():
    reports = []
    if os.path.exists(REPORTS_DIR):
        for scanner in ["pip-audit", "trivy", "safety", "sbom"]:
            d = os.path.join(REPORTS_DIR, scanner)
            if os.path.exists(d):
                for f in sorted(os.listdir(d), reverse=True):
                    if f.endswith(".json"):
                        fpath = os.path.join(d, f)
                        reports.append({
                            "scanner": scanner,
                            "filename": f,
                            "size_kb": round(os.path.getsize(fpath) / 1024, 2),
                            "modified": datetime.fromtimestamp(os.path.getmtime(fpath)).isoformat(),
                        })
    return {"reports": reports}


# ── pip-audit ─────────────────────────────────────────────────────────────────

@router.post("/scan/pip-audit")
def run_pip_audit(
    target_path: str = Query(..., description="Absolute path to project, e.g. /home/kali/pygoat"),
    db: Session = Depends(get_db),
):
    if not _check_tool("pip-audit"):
        return {"status": "error", "message": "pip-audit not installed. Run: pip install pip-audit"}

    project_dir, err = _resolve_target(target_path)
    if err:
        return {"status": "error", "message": err}

    req_file = _find_requirements(project_dir)
    if not req_file:
        return {"status": "error", "message": f"No requirements.txt found in {project_dir}"}

    out_dir  = os.path.join(REPORTS_DIR, "pip-audit")
    os.makedirs(out_dir, exist_ok=True)
    out_file = os.path.join(out_dir, f"pip_audit_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
    start    = time.time()

    try:
        result = subprocess.run(
            ["pip-audit", "--requirement", req_file, "--format", "json",
             "--output", out_file, "--no-deps"],
            capture_output=True, text=True, timeout=180, cwd=project_dir,
        )
        duration = time.time() - start

        count = 0
        if os.path.exists(out_file) and os.path.getsize(out_file) > 0:
            with open(out_file) as f:
                raw = json.load(f)
            deps  = raw if isinstance(raw, list) else raw.get("dependencies", [])
            count = parse_pip_audit_json(deps, db)

        db.add(ScanHistory(
            scanner="pip-audit", scan_date=datetime.utcnow(),
            vulnerabilities_found=count, duration=round(duration, 2),
            status="success" if result.returncode in [0, 1] else "error",
        ))
        db.commit()

        return {
            "status": "success", "scanner": "pip-audit",
            "target": project_dir, "requirements_file": req_file,
            "vulnerabilities_found": count, "duration_seconds": round(duration, 2),
            "note": "Severity enriched via OSV API + keyword analysis",
        }
    except subprocess.TimeoutExpired:
        return {"status": "error", "message": "pip-audit timed out"}
    except Exception as e:
        logger.error(f"pip-audit error: {e}")
        return {"status": "error", "message": str(e)}


# ── Safety → OSV direct ───────────────────────────────────────────────────────

@router.post("/scan/safety")
def run_safety(
    target_path: str = Query(..., description="Absolute path to project"),
    db: Session = Depends(get_db),
):
    """
    Safety 3.x now requires a paid API key. This endpoint uses the OSV.dev
    API directly — same vulnerability data, free, no account needed.
    """
    project_dir, err = _resolve_target(target_path)
    if err:
        return {"status": "error", "message": err}

    req_file = _find_requirements(project_dir)
    if not req_file:
        return {"status": "error", "message": f"No requirements.txt found in {project_dir}"}

    start = time.time()
    try:
        count    = parse_safety_via_osv(req_file, db)
        duration = time.time() - start

        db.add(ScanHistory(
            scanner="safety", scan_date=datetime.utcnow(),
            vulnerabilities_found=count, duration=round(duration, 2),
            status="success",
        ))
        db.commit()

        return {
            "status": "success", "scanner": "safety (OSV)",
            "target": project_dir, "requirements_file": req_file,
            "vulnerabilities_found": count, "duration_seconds": round(duration, 2),
            "note": "Uses OSV.dev API — no Safety API key required",
        }
    except Exception as e:
        logger.error(f"safety/OSV error: {e}")
        return {"status": "error", "message": str(e)}


# ── Trivy ─────────────────────────────────────────────────────────────────────

@router.post("/scan/trivy")
def run_trivy(
    target_path: str = Query(..., description="Absolute path to project"),
    db: Session = Depends(get_db),
):
    if not _check_tool("trivy"):
        return {"status": "error",
                "message": "trivy not installed. See: https://trivy.dev/latest/getting-started/installation/"}

    project_dir, err = _resolve_target(target_path)
    if err:
        return {"status": "error", "message": err}

    out_dir  = os.path.join(REPORTS_DIR, "trivy")
    os.makedirs(out_dir, exist_ok=True)
    out_file = os.path.join(out_dir, f"trivy_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json")
    start    = time.time()

    try:
        # Simple full filesystem scan — same as the original working version
        # No extra flags that might limit what trivy finds
        result = subprocess.run(
            ["trivy", "fs", project_dir,
             "--format", "json",
             "--output", out_file,
             "--quiet"],
            capture_output=True, text=True, timeout=600,
        )
        duration = time.time() - start
        count    = parse_trivy(out_file, db) if os.path.exists(out_file) else 0

        db.add(ScanHistory(
            scanner="trivy", scan_date=datetime.utcnow(),
            vulnerabilities_found=count, duration=round(duration, 2),
            status="success" if result.returncode == 0 else "error",
        ))
        db.commit()

        return {
            "status": "success", "scanner": "trivy",
            "target": project_dir,
            "vulnerabilities_found": count, "duration_seconds": round(duration, 2),
            "note": "Full filesystem scan — OS + library vulns with NVD CVSS scores",
        }
    except subprocess.TimeoutExpired:
        return {"status": "error", "message": "trivy timed out (>600s)"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


# ── Run all ───────────────────────────────────────────────────────────────────

@router.post("/scan/run")
def run_all_scans(
    target_path: str = Query(..., description="Absolute path to project"),
    db: Session = Depends(get_db),
):
    results = {}
    for name, fn in [("pip-audit", run_pip_audit), ("safety", run_safety), ("trivy", run_trivy)]:
        try:
            results[name] = fn(target_path=target_path, db=db)
        except Exception as e:
            results[name] = {"status": "error", "message": str(e)}

    total = sum(r.get("vulnerabilities_found", 0) for r in results.values() if isinstance(r, dict))
    return {
        "status": "completed", "target": target_path,
        "results": results, "total_vulnerabilities_found": total,
    }

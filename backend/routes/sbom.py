"""
SBOM Generation Route
Generates a real CycloneDX 1.4 SBOM from the packages and vulnerabilities
already stored in the database (populated by pip-audit / trivy / safety scans).
No external tool needed — pure Python, always available.
"""

import json
import csv
import io
import os
import uuid
from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse, StreamingResponse, Response
from sqlalchemy.orm import Session
from sqlalchemy import func

from backend.database import get_db, Package, Vulnerability, SbomComponent

router = APIRouter()

REPORTS_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "..", "..", "reports", "sbom")
)


# ── helpers ───────────────────────────────────────────────────────────────────

def _severity_to_rating(severity: str) -> dict:
    score_map = {
        "critical": 9.5, "high": 7.5, "medium": 5.0, "low": 2.0, "unknown": 0.0
    }
    method_map = {
        "critical": "CVSSv3", "high": "CVSSv3",
        "medium": "CVSSv3", "low": "CVSSv3", "unknown": "other"
    }
    return {
        "score":  score_map.get(severity, 0.0),
        "severity": severity.upper() if severity != "unknown" else "UNKNOWN",
        "method": method_map.get(severity, "other"),
        "vector": "",
    }


def _build_cyclonedx(db: Session, target_path: str = "") -> dict:
    """Build a CycloneDX 1.4 SBOM document from the DB."""

    # Gather all packages
    packages = db.query(Package).order_by(Package.name).all()

    # Gather all vulnerabilities, group by package
    vulns_by_pkg: dict[str, list] = {}
    all_vulns = db.query(Vulnerability).order_by(
        Vulnerability.package_name, Vulnerability.vulnerability_id
    ).all()
    for v in all_vulns:
        vulns_by_pkg.setdefault(v.package_name, []).append(v)

    # Build components list
    components = []
    seen = set()
    for pkg in packages:
        key = f"{pkg.name.lower()}=={pkg.version}"
        if key in seen:
            continue
        seen.add(key)

        pkg_vulns = vulns_by_pkg.get(pkg.name, [])
        # PURL (Package URL) — standard identifier
        purl = f"pkg:pypi/{pkg.name.lower()}@{pkg.version}"

        component = {
            "type": "library",
            "bom-ref": f"{pkg.name.lower()}-{pkg.version}",
            "name": pkg.name,
            "version": pkg.version,
            "purl": purl,
            "properties": [
                {"name": "risk_score", "value": str(pkg.risk_score)},
                {"name": "vulnerability_count", "value": str(len(pkg_vulns))},
            ],
        }
        if pkg_vulns:
            component["evidence"] = {
                "identity": {
                    "field": "purl",
                    "confidence": 1.0,
                    "methods": [{"technique": "manifest-analysis", "confidence": 1.0}],
                }
            }
        components.append(component)

    # Also add components from sbom_components table (from CycloneDX tool if run)
    db_sbom = db.query(SbomComponent).all()
    for c in db_sbom:
        key = f"{c.component_name.lower()}=={c.version}"
        if key in seen:
            continue
        seen.add(key)
        components.append({
            "type": c.type or "library",
            "bom-ref": f"{c.component_name.lower()}-{c.version}",
            "name": c.component_name,
            "version": c.version,
            "purl": c.purl or f"pkg:pypi/{c.component_name.lower()}@{c.version}",
        })

    # Build vulnerabilities list in CycloneDX format
    cdx_vulns = []
    seen_vids = set()
    for v in all_vulns:
        if v.vulnerability_id in seen_vids:
            continue
        seen_vids.add(v.vulnerability_id)

        cdx_vuln = {
            "id": v.vulnerability_id,
            "source": {
                "name": "NVD" if v.vulnerability_id.startswith("CVE") else "OSV",
                "url": (
                    f"https://nvd.nist.gov/vuln/detail/{v.vulnerability_id}"
                    if v.vulnerability_id.startswith("CVE")
                    else f"https://osv.dev/vulnerability/{v.vulnerability_id}"
                ),
            },
            "ratings": [_severity_to_rating(v.severity)],
            "description": v.description or "",
            "affects": [
                {
                    "ref": f"{v.package_name.lower()}-{v.current_version}",
                    "versions": [
                        {
                            "version": v.current_version,
                            "status": "affected",
                        }
                    ],
                }
            ],
            "analysis": {
                "state": "in_triage",
                "detail": f"Detected by {v.scanner}. Fix available: {v.fixed_version}",
            },
            "created": v.created_at.isoformat() if v.created_at else "",
        }

        if v.cvss_score and v.cvss_score > 0:
            cdx_vuln["ratings"][0]["score"] = v.cvss_score

        if v.published_date:
            cdx_vuln["published"] = v.published_date

        if v.fixed_version and v.fixed_version != "N/A":
            cdx_vuln["recommendation"] = f"Upgrade to {v.fixed_version}"

        cdx_vulns.append(cdx_vuln)

    # Summary stats
    sev_counts = dict(
        db.query(Vulnerability.severity, func.count(Vulnerability.id))
        .group_by(Vulnerability.severity).all()
    )

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.4",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [
                {
                    "vendor": "PyGoat Vulnerability Platform",
                    "name": "PyGoat-VulnPlatform",
                    "version": "2.0.0",
                }
            ],
            "component": {
                "type": "application",
                "name": os.path.basename(target_path) if target_path else "scanned-project",
                "version": "unknown",
                "description": f"SBOM generated from security scan. Target: {target_path or 'unknown'}",
            },
            "properties": [
                {"name": "total_components",     "value": str(len(components))},
                {"name": "total_vulnerabilities","value": str(len(cdx_vulns))},
                {"name": "critical",             "value": str(sev_counts.get("critical", 0))},
                {"name": "high",                 "value": str(sev_counts.get("high", 0))},
                {"name": "medium",               "value": str(sev_counts.get("medium", 0))},
                {"name": "low",                  "value": str(sev_counts.get("low", 0))},
                {"name": "scanner",              "value": "pip-audit + trivy + safety/OSV"},
                {"name": "target_path",          "value": target_path or ""},
            ],
        },
        "components":      components,
        "vulnerabilities": cdx_vulns,
    }


# ── routes ────────────────────────────────────────────────────────────────────

@router.post("/sbom/generate")
def generate_sbom(
    target_path: str = "",
    db: Session = Depends(get_db),
):
    """
    Generate a CycloneDX 1.4 SBOM from the current database contents.
    Saves to reports/sbom/ and returns the document + summary stats.
    """
    pkg_count  = db.query(Package).count()
    vuln_count = db.query(Vulnerability).count()

    if pkg_count == 0 and vuln_count == 0:
        return {
            "status": "error",
            "message": "No scan data found. Run at least one scan first (pip-audit, trivy, or safety).",
        }

    sbom = _build_cyclonedx(db, target_path)

    # Save to disk
    os.makedirs(REPORTS_DIR, exist_ok=True)
    filename = f"sbom_cyclonedx_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    filepath = os.path.join(REPORTS_DIR, filename)
    with open(filepath, "w") as f:
        json.dump(sbom, f, indent=2, default=str)

    # Also persist components to DB for the SBOM viewer
    for comp in sbom["components"]:
        exists = db.query(SbomComponent).filter(
            SbomComponent.component_name == comp["name"],
            SbomComponent.version        == comp["version"],
        ).first()
        if not exists:
            db.add(SbomComponent(
                component_name = comp["name"],
                version        = comp["version"],
                type           = comp.get("type", "library"),
                purl           = comp.get("purl", ""),
            ))
    db.commit()

    meta = sbom["metadata"]
    props = {p["name"]: p["value"] for p in meta.get("properties", [])}

    return {
        "status":            "success",
        "format":            "CycloneDX 1.4",
        "serial_number":     sbom["serialNumber"],
        "generated_at":      meta["timestamp"],
        "saved_as":          filename,
        "components":        int(props.get("total_components", 0)),
        "vulnerabilities":   int(props.get("total_vulnerabilities", 0)),
        "severity_summary": {
            "critical": int(props.get("critical", 0)),
            "high":     int(props.get("high", 0)),
            "medium":   int(props.get("medium", 0)),
            "low":      int(props.get("low", 0)),
        },
    }


@router.get("/sbom/export/json")
def export_sbom_json(
    target_path: str = "",
    db: Session = Depends(get_db),
):
    """Download the SBOM as a CycloneDX JSON file."""
    pkg_count = db.query(Package).count()
    if pkg_count == 0:
        return JSONResponse(
            {"error": "No scan data. Run a scan first."},
            status_code=400,
        )
    sbom     = _build_cyclonedx(db, target_path)
    content  = json.dumps(sbom, indent=2, default=str)
    filename = f"sbom_cyclonedx_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
    return Response(
        content       = content,
        media_type    = "application/json",
        headers       = {"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/sbom/export/csv")
def export_sbom_csv(
    db: Session = Depends(get_db),
):
    """Download all components + their vulnerabilities as a CSV."""
    packages = db.query(Package).order_by(Package.name).all()
    vulns_by_pkg: dict[str, list] = {}
    for v in db.query(Vulnerability).all():
        vulns_by_pkg.setdefault(v.package_name, []).append(v)

    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow([
        "component", "version", "purl",
        "vulnerability_id", "severity", "cvss_score",
        "fixed_version", "scanner", "description",
    ])

    for pkg in packages:
        purl     = f"pkg:pypi/{pkg.name.lower()}@{pkg.version}"
        pkg_vulns = vulns_by_pkg.get(pkg.name, [])
        if pkg_vulns:
            for v in pkg_vulns:
                writer.writerow([
                    pkg.name, pkg.version, purl,
                    v.vulnerability_id, v.severity, v.cvss_score,
                    v.fixed_version, v.scanner,
                    (v.description or "")[:200],
                ])
        else:
            writer.writerow([pkg.name, pkg.version, purl, "", "", "", "", "", ""])

    filename = f"sbom_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
    return Response(
        content    = output.getvalue(),
        media_type = "text/csv",
        headers    = {"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get("/sbom/stats")
def sbom_stats(db: Session = Depends(get_db)):
    """Quick stats for the SBOM page header cards."""
    pkg_count  = db.query(Package).count()
    vuln_count = db.query(Vulnerability).count()
    sev = dict(
        db.query(Vulnerability.severity, func.count(Vulnerability.id))
        .group_by(Vulnerability.severity).all()
    )
    scanners = [
        r[0] for r in
        db.query(Vulnerability.scanner).distinct().all()
    ]

    # List saved SBOM files
    saved = []
    if os.path.exists(REPORTS_DIR):
        for f in sorted(os.listdir(REPORTS_DIR), reverse=True):
            if f.endswith(".json"):
                fp = os.path.join(REPORTS_DIR, f)
                saved.append({
                    "filename":    f,
                    "size_kb":     round(os.path.getsize(fp) / 1024, 2),
                    "generated":   datetime.fromtimestamp(os.path.getmtime(fp)).isoformat(),
                })

    return {
        "components":      pkg_count,
        "vulnerabilities": vuln_count,
        "severity":        sev,
        "scanners_used":   scanners,
        "saved_reports":   saved,
        "ready":           pkg_count > 0,
    }

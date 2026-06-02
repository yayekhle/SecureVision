from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session
from sqlalchemy import func
from typing import Optional
from backend.database import get_db, Vulnerability, Package, ScanHistory, SbomComponent
from pydantic import BaseModel
from datetime import datetime

router = APIRouter()


class VulnOut(BaseModel):
    id: int
    package_name: str
    current_version: str
    vulnerability_id: str
    severity: str
    fixed_version: str
    scanner: str
    description: str
    cvss_score: float
    published_date: str
    created_at: datetime

    class Config:
        from_attributes = True


@router.get("/vulnerabilities")
def get_vulnerabilities(
    db: Session = Depends(get_db),
    severity: Optional[str] = None,
    scanner: Optional[str] = None,
    search: Optional[str] = None,
    skip: int = 0,
    limit: int = 50,
):
    q = db.query(Vulnerability)
    if severity:
        q = q.filter(Vulnerability.severity == severity.lower())
    if scanner:
        q = q.filter(Vulnerability.scanner == scanner.lower())
    if search:
        q = q.filter(
            Vulnerability.package_name.ilike(f"%{search}%") |
            Vulnerability.vulnerability_id.ilike(f"%{search}%") |
            Vulnerability.description.ilike(f"%{search}%")
        )
    total = q.count()
    items = q.order_by(Vulnerability.created_at.desc()).offset(skip).limit(limit).all()
    return {"total": total, "items": [VulnOut.model_validate(v) for v in items]}


@router.delete("/vulnerabilities/clear")
def clear_vulnerabilities(db: Session = Depends(get_db)):
    count = db.query(Vulnerability).count()
    db.query(Vulnerability).delete()
    db.commit()
    return {"message": f"Deleted {count} vulnerabilities"}


@router.get("/stats")
def get_stats(db: Session = Depends(get_db)):
    total = db.query(Vulnerability).count()
    by_severity = dict(
        db.query(Vulnerability.severity, func.count(Vulnerability.id))
        .group_by(Vulnerability.severity).all()
    )
    by_scanner = dict(
        db.query(Vulnerability.scanner, func.count(Vulnerability.id))
        .group_by(Vulnerability.scanner).all()
    )
    packages_count = db.query(Package).count()
    critical = by_severity.get("critical", 0)
    high = by_severity.get("high", 0)
    medium = by_severity.get("medium", 0)
    low = by_severity.get("low", 0)
    unknown = by_severity.get("unknown", 0)

    top_packages = (
        db.query(Vulnerability.package_name, func.count(Vulnerability.id).label("vuln_count"))
        .group_by(Vulnerability.package_name)
        .order_by(func.count(Vulnerability.id).desc())
        .limit(10).all()
    )

    return {
        "total_vulnerabilities": total,
        "packages_count": packages_count,
        "by_severity": {
            "critical": critical,
            "high": high,
            "medium": medium,
            "low": low,
            "unknown": unknown,
        },
        "by_scanner": by_scanner,
        "top_packages": [{"name": p[0], "count": p[1]} for p in top_packages],
    }


@router.get("/dashboard/stats")
def get_dashboard_stats(db: Session = Depends(get_db)):
    return get_stats(db)


@router.get("/packages")
def get_packages(db: Session = Depends(get_db), skip: int = 0, limit: int = 50):
    pkgs = db.query(Package).offset(skip).limit(limit).all()
    total = db.query(Package).count()
    result = []
    for p in pkgs:
        vuln_count = db.query(Vulnerability).filter(Vulnerability.package_name == p.name).count()
        result.append({
            "id": p.id,
            "name": p.name,
            "version": p.version,
            "risk_score": p.risk_score,
            "vulnerability_count": vuln_count,
        })
    return {"total": total, "items": result}


@router.get("/scan-history")
def get_scan_history(db: Session = Depends(get_db)):
    history = db.query(ScanHistory).order_by(ScanHistory.scan_date.desc()).limit(50).all()
    return [
        {
            "id": h.id,
            "scanner": h.scanner,
            "scan_date": h.scan_date.isoformat(),
            "vulnerabilities_found": h.vulnerabilities_found,
            "duration": h.duration,
            "status": h.status,
        }
        for h in history
    ]


@router.get("/sbom")
def get_sbom(db: Session = Depends(get_db), skip: int = 0, limit: int = 100):
    components = db.query(SbomComponent).offset(skip).limit(limit).all()
    total = db.query(SbomComponent).count()
    return {
        "total": total,
        "items": [
            {
                "id": c.id,
                "component_name": c.component_name,
                "version": c.version,
                "type": c.type,
                "purl": c.purl,
            }
            for c in components
        ],
    }


@router.post("/vulnerabilities/dedup")
def dedup_vulnerabilities(db: Session = Depends(get_db)):
    """
    Remove duplicate vulnerabilities.
    Keeps the best row (highest CVSS, most complete data) per pkg+vuln_id pair.
    Run this after importing from multiple scanners.
    """
    from sqlalchemy import text

    # Find all (package_name, vulnerability_id) pairs that have >1 row
    dupes = (
        db.query(Vulnerability.package_name, Vulnerability.vulnerability_id)
        .group_by(Vulnerability.package_name, Vulnerability.vulnerability_id)
        .having(func.count(Vulnerability.id) > 1)
        .all()
    )

    removed = 0
    for pkg_name, vuln_id in dupes:
        rows = (
            db.query(Vulnerability)
            .filter(
                Vulnerability.package_name    == pkg_name,
                Vulnerability.vulnerability_id == vuln_id,
            )
            .order_by(
                Vulnerability.cvss_score.desc(),     # prefer highest CVSS
                Vulnerability.description.desc(),    # prefer most description
            )
            .all()
        )
        # Keep first (best), delete the rest
        for row in rows[1:]:
            db.delete(row)
            removed += 1

    db.commit()
    return {
        "status":  "success",
        "duplicate_groups_found": len(dupes),
        "rows_removed": removed,
        "message": f"Removed {removed} duplicate rows across {len(dupes)} CVE groups",
    }

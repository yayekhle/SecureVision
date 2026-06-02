"""
Remediation Advisor
Groups vulnerabilities by package and generates actionable upgrade commands.
"""
from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from sqlalchemy import func
from backend.database import get_db, Vulnerability, Package

router = APIRouter()

SEV_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "unknown": 0}


@router.get("/remediation")
def get_remediation(db: Session = Depends(get_db)):
    """
    For every vulnerable package: pick the best fix version,
    show all CVEs it would fix, generate pip install command.
    """
    rows = (
        db.query(Vulnerability)
        .order_by(Vulnerability.package_name, Vulnerability.severity)
        .all()
    )

    by_pkg: dict[str, dict] = {}
    for v in rows:
        p = v.package_name
        if p not in by_pkg:
            by_pkg[p] = {
                "package":        p,
                "current_version": v.current_version,
                "worst_severity": "unknown",
                "worst_rank":     0,
                "cves":           [],
                "fix_versions":   set(),
                "scanners":       set(),
                "total":          0,
            }
        entry = by_pkg[p]
        rank = SEV_RANK.get(v.severity, 0)
        if rank > entry["worst_rank"]:
            entry["worst_rank"]     = rank
            entry["worst_severity"] = v.severity

        entry["cves"].append({
            "id":       v.vulnerability_id,
            "severity": v.severity,
            "cvss":     v.cvss_score,
            "fix":      v.fixed_version,
            "scanner":  v.scanner,
        })
        if v.fixed_version and v.fixed_version != "N/A":
            entry["fix_versions"].add(v.fixed_version)
        entry["scanners"].add(v.scanner)
        entry["total"] += 1

    results = []
    for pkg, data in sorted(
        by_pkg.items(),
        key=lambda x: x[1]["worst_rank"],
        reverse=True,
    ):
        # Parse comma-separated fix versions (trivy stores "6.0.4, 5.2.13, 4.2.30")
        # and pick the highest single version using packaging.version
        from packaging.version import Version, InvalidVersion
        all_raw = set()
        for fv in data["fix_versions"]:
            for part in fv.split(","):
                part = part.strip()
                if part and part != "N/A":
                    all_raw.add(part)
        parsed = []
        for fv in all_raw:
            try:
                parsed.append((Version(fv), fv))
            except InvalidVersion:
                pass
        parsed.sort(reverse=True)
        best_fix = parsed[0][1] if parsed else None

        cmd = (
            f"pip install '{pkg}>={best_fix}'"
            if best_fix
            else f"# No fix available for {pkg}"
        )

        results.append({
            "package":         pkg,
            "current_version": data["current_version"],
            "worst_severity":  data["worst_severity"],
            "total_cves":      data["total"],
            "best_fix":        best_fix,
            "all_fix_versions": [v for _, v in parsed],
            "pip_command":     cmd,
            "scanners":        list(data["scanners"]),
            "cves":            sorted(
                data["cves"],
                key=lambda c: SEV_RANK.get(c["severity"], 0),
                reverse=True,
            )[:10],  # top 10 per package for UI
        })

    # Summary
    fixable   = sum(1 for r in results if r["best_fix"])
    no_fix    = sum(1 for r in results if not r["best_fix"])
    total_cves = sum(r["total_cves"] for r in results)

    return {
        "summary": {
            "packages_affected": len(results),
            "packages_fixable":  fixable,
            "packages_no_fix":   no_fix,
            "total_cves":        total_cves,
        },
        "items": results,
    }


@router.get("/remediation/pip-requirements")
def export_fixed_requirements(db: Session = Depends(get_db)):
    """
    Generate a new requirements.txt with all packages pinned to their
    recommended fixed versions. Returns plain text.
    """
    from fastapi.responses import Response

    rows = (
        db.query(Vulnerability)
        .order_by(Vulnerability.package_name)
        .all()
    )

    best_fix: dict[str, tuple[str, str]] = {}  # pkg → (current, fix)
    for v in rows:
        p = v.package_name
        if v.fixed_version and v.fixed_version != "N/A":
            if p not in best_fix:
                best_fix[p] = (v.current_version, v.fixed_version)

    lines = ["# Auto-generated fixed requirements by PyGoat Vulnerability Platform", ""]
    for pkg, (cur, fix) in sorted(best_fix.items()):
        lines.append(f"{pkg}>={fix}  # was {cur}")

    return Response(
        content    = "\n".join(lines),
        media_type = "text/plain",
        headers    = {"Content-Disposition": "attachment; filename=requirements_fixed.txt"},
    )

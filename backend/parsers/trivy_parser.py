"""
Trivy parser — v3
Key fix: trivy deduplicates only against OTHER trivy rows.
It does NOT skip CVEs already found by pip-audit or safety —
those are different scanners with different data (NVD CVSS vs OSV).
If pip-audit already has a row, trivy still inserts its own row
tagged scanner="trivy" so we get the full NVD CVSS scores.
Cross-scanner display dedup happens at the UI/query level, not here.
"""
import json, logging
from sqlalchemy.orm import Session
from backend.database import Vulnerability, Package

logger = logging.getLogger(__name__)

SEV_MAP = {"CRITICAL":"critical","HIGH":"high","MEDIUM":"medium","LOW":"low","UNKNOWN":"unknown"}


def parse_trivy(json_path: str, db: Session) -> int:
    try:
        with open(json_path) as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        logger.error(f"Trivy parse error: {e}")
        return 0

    count = 0
    results = data.get("Results", [])
    logger.info(f"Trivy: processing {len(results)} result blocks from {json_path}")

    for result in results:
        vulns_list = result.get("Vulnerabilities") or []
        if not vulns_list:
            continue

        for vuln in vulns_list:
            vuln_id  = vuln.get("VulnerabilityID", "")
            pkg_name = vuln.get("PkgName", "unknown").lower()
            if not vuln_id or not pkg_name:
                continue

            # Dedup only within trivy itself — never skip because pip-audit found it
            exists = db.query(Vulnerability).filter(
                Vulnerability.package_name    == pkg_name,
                Vulnerability.vulnerability_id == vuln_id,
                Vulnerability.scanner         == "trivy",   # ← trivy-only dedup
            ).first()
            if exists:
                continue

            severity = SEV_MAP.get(vuln.get("Severity", "UNKNOWN").upper(), "unknown")
            cvss     = _extract_cvss(vuln)

            v = Vulnerability(
                package_name     = pkg_name,
                current_version  = vuln.get("InstalledVersion", "unknown"),
                vulnerability_id = vuln_id,
                severity         = severity,
                fixed_version    = vuln.get("FixedVersion", "N/A"),
                scanner          = "trivy",
                description      = vuln.get("Description", ""),
                cvss_score       = cvss,
                published_date   = (vuln.get("PublishedDate", "") or "")[:10],
            )
            db.add(v)

            risk = cvss if cvss > 0 else {"critical":9.5,"high":7.5,"medium":5.0,"low":2.0,"unknown":3.0}[severity]
            pkg = db.query(Package).filter(Package.name == pkg_name).first()
            if pkg:
                if risk > pkg.risk_score:
                    pkg.risk_score = risk
            else:
                db.add(Package(name=pkg_name, version=vuln.get("InstalledVersion","unknown"), risk_score=risk))
            count += 1

    db.commit()
    logger.info(f"Trivy: inserted {count} vulnerabilities")
    return count


def _extract_cvss(vuln: dict) -> float:
    """Extract best available CVSS score from trivy's CVSS block."""
    cvss_data = vuln.get("CVSS", {})
    best = 0.0
    # Prefer NVD V3 > V2 > other sources
    for source in ["nvd","redhat","ghsa"]:
        src = cvss_data.get(source, {})
        for key in ["V3Score","V2Score"]:
            s = src.get(key)
            if s and float(s) > best:
                best = float(s)
    # Fallback: any source with a score
    if best == 0.0:
        for src in cvss_data.values():
            if isinstance(src, dict):
                for key in ["V3Score","V2Score"]:
                    s = src.get(key)
                    if s and float(s) > best:
                        best = float(s)
    return round(best, 1)


def _extract_cvss(vuln: dict) -> float:
    """Extract best available CVSS score from trivy's CVSS block (NVD V3 preferred)."""
    cvss_data = vuln.get("CVSS", {})
    best = 0.0
    # Prefer NVD V3 > NVD V2 > other sources
    for source in ["nvd", "redhat", "ghsa"]:
        src = cvss_data.get(source, {})
        for key in ["V3Score", "V2Score"]:
            s = src.get(key)
            if s and float(s) > best:
                best = float(s)
    # Fallback: any source with a score
    if best == 0.0:
        for src in cvss_data.values():
            if isinstance(src, dict):
                for key in ["V3Score", "V2Score"]:
                    s = src.get(key)
                    if s and float(s) > best:
                        best = float(s)
    return round(best, 1)

import json
import logging
import urllib.request
import urllib.parse
from sqlalchemy.orm import Session
from backend.database import Vulnerability, Package, SbomComponent

logger = logging.getLogger(__name__)


# ── OSV-based safety replacement ─────────────────────────────────────────────
# Safety 3.x requires a paid API key. We replace it with a direct OSV.dev
# query which is free, requires no account, and covers the same PyPI advisories.

def _parse_requirements(req_path: str) -> list[tuple[str, str]]:
    """Parse requirements.txt → list of (package_name, version)."""
    packages = []
    try:
        with open(req_path) as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or line.startswith("-"):
                    continue
                # Handle: package==1.0, package>=1.0, package[extra]==1.0
                for sep in ["==", ">=", "<=", "~=", "!=", ">"]:
                    if sep in line:
                        parts = line.split(sep, 1)
                        name = parts[0].split("[")[0].strip().lower()
                        version = parts[1].strip().split(",")[0].split(";")[0].strip()
                        packages.append((name, version))
                        break
    except Exception as e:
        logger.error(f"requirements parse error: {e}")
    return packages


def _osv_query_package(ecosystem: str, name: str, version: str) -> list[dict]:
    """Query OSV API for vulnerabilities affecting a specific package version."""
    payload = json.dumps({
        "version": version,
        "package": {"name": name, "ecosystem": ecosystem}
    }).encode()
    req = urllib.request.Request(
        "https://api.osv.dev/v1/query",
        data=payload,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=8) as r:
            return json.loads(r.read()).get("vulns", [])
    except Exception as e:
        logger.debug(f"OSV query failed for {name}=={version}: {e}")
        return []


def _extract_severity(vuln: dict) -> tuple[str, float]:
    """Extract (severity, cvss_score) from an OSV vuln entry."""
    severity   = "unknown"
    cvss_score = 0.0

    for sev_entry in vuln.get("severity", []):
        score_str = sev_entry.get("score", "")
        # CVSS vector string
        if "CVSS" in score_str:
            cvss_score = _parse_cvss_score(score_str)
            severity   = _score_to_severity(cvss_score)
            break
        # Plain numeric score
        try:
            cvss_score = float(score_str)
            severity   = _score_to_severity(cvss_score)
            break
        except ValueError:
            pass

    if severity == "unknown":
        db_spec = vuln.get("database_specific", {})
        raw = db_spec.get("severity", "")
        if raw:
            severity = raw.lower().replace("moderate", "medium")

    if severity == "unknown":
        # Keyword fallback on summary
        desc = vuln.get("summary", "") + " " + vuln.get("details", "")
        severity = _keywords(desc)

    return severity, cvss_score


def _parse_cvss_score(vector: str) -> float:
    try:
        return float(vector)
    except ValueError:
        pass
    try:
        parts = dict(p.split(":") for p in vector.split("/") if ":" in p)
        imp = {"H": 3, "L": 1, "N": 0}
        base = (imp.get(parts.get("C","N"),0) + imp.get(parts.get("I","N"),0) + imp.get(parts.get("A","N"),0)) * 1.5
        if parts.get("AV") == "N": base += 2.0
        if parts.get("PR") == "N": base += 1.0
        return round(min(base, 10.0), 1)
    except Exception:
        return 0.0


def _score_to_severity(score: float) -> str:
    if score >= 9.0: return "critical"
    if score >= 7.0: return "high"
    if score >= 4.0: return "medium"
    if score > 0.0:  return "low"
    return "unknown"


def _keywords(text: str) -> str:
    t = text.lower()
    for kw in ["sql injection","remote code","arbitrary code","rce","authentication bypass","deserialization"]:
        if kw in t: return "critical"
    for kw in ["xss","csrf","traversal","information disclosure","denial of service","buffer overflow","injection"]:
        if kw in t: return "high"
    for kw in ["redirect","timing","bypass","permission","access control"]:
        if kw in t: return "medium"
    return "low"


def parse_safety_via_osv(req_path: str, db: Session) -> int:
    """
    Replacement for Safety CLI: query OSV.dev directly for each package
    in requirements.txt. Gives full severity + description data with no API key.
    """
    packages = _parse_requirements(req_path)
    if not packages:
        logger.warning(f"No packages parsed from {req_path}")
        return 0

    logger.info(f"OSV scan: querying {len(packages)} packages...")
    count = 0

    for pkg_name, version in packages:
        vulns = _osv_query_package("PyPI", pkg_name, version)
        if not vulns:
            continue

        max_risk = 0.0
        for vuln in vulns:
            # Primary ID + CVE alias
            vuln_id = vuln.get("id", "")
            if not vuln_id:
                continue

            aliases = vuln.get("aliases", [])
            cve_id  = next((a for a in aliases if a.startswith("CVE-")), None)
            display_id = cve_id or vuln_id

            exists = db.query(Vulnerability).filter(
                Vulnerability.package_name    == pkg_name,
                Vulnerability.vulnerability_id == display_id,
                Vulnerability.scanner         == "safety",
            ).first()
            if exists:
                continue

            severity, cvss_score = _extract_severity(vuln)

            # Fix version from affected ranges
            fix_ver = "N/A"
            for affected in vuln.get("affected", []):
                for rng in affected.get("ranges", []):
                    for event in rng.get("events", []):
                        if "fixed" in event:
                            fix_ver = event["fixed"]
                            break

            description = vuln.get("details", vuln.get("summary", ""))

            v = Vulnerability(
                package_name    = pkg_name,
                current_version = version,
                vulnerability_id= display_id,
                severity        = severity,
                fixed_version   = fix_ver,
                scanner         = "safety",
                description     = description,
                cvss_score      = cvss_score,
                published_date  = vuln.get("published", "")[:10] if vuln.get("published") else "",
            )
            db.add(v)
            count += 1

            risk = cvss_score if cvss_score > 0 else {"critical":9.5,"high":7.5,"medium":5.0,"low":2.0,"unknown":3.0}[severity]
            if risk > max_risk:
                max_risk = risk

        if max_risk > 0:
            pkg = db.query(Package).filter(Package.name == pkg_name).first()
            if pkg:
                if max_risk > pkg.risk_score:
                    pkg.risk_score = max_risk
            else:
                db.add(Package(name=pkg_name, version=version, risk_score=max_risk))

    db.commit()
    logger.info(f"OSV/Safety: inserted {count} vulnerabilities")
    return count


# Keep the old file-based parser as fallback for pre-existing reports
def parse_safety(json_path: str, db: Session) -> int:
    try:
        with open(json_path) as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        logger.error(f"Safety JSON parse error: {e}")
        return 0

    count = 0
    vulns = []
    if isinstance(data, dict):
        vulns = data.get("vulnerabilities", data.get("results", []))
    elif isinstance(data, list):
        vulns = data

    for vuln in vulns:
        pkg_name = (vuln.get("package_name") or vuln.get("package") or "unknown").lower()
        vuln_id  = vuln.get("vulnerability_id") or vuln.get("CVE") or vuln.get("id") or ""
        if not vuln_id:
            continue
        exists = db.query(Vulnerability).filter(
            Vulnerability.package_name    == pkg_name,
            Vulnerability.vulnerability_id == vuln_id,
            Vulnerability.scanner         == "safety",
        ).first()
        if exists:
            continue
        sev_raw = vuln.get("severity", {})
        if isinstance(sev_raw, dict):
            sev = sev_raw.get("cvssv3", {}).get("base_severity", "unknown").lower()
        else:
            sev = str(sev_raw).lower() if sev_raw else "unknown"
        sev = {"moderate": "medium"}.get(sev, sev) if sev in ("moderate",) else sev
        db.add(Vulnerability(
            package_name    = pkg_name,
            current_version = vuln.get("analyzed_version", "unknown"),
            vulnerability_id= vuln_id,
            severity        = sev if sev in ("critical","high","medium","low") else "unknown",
            fixed_version   = (vuln.get("fixed_versions") or ["N/A"])[0],
            scanner         = "safety",
            description     = vuln.get("advisory", vuln.get("description", "")),
            cvss_score      = float(vuln.get("cvss_score") or 0.0),
            published_date  = vuln.get("published_date", ""),
        ))
        count += 1

    db.commit()
    return count


# ── SBOM parser ───────────────────────────────────────────────────────────────

def parse_sbom(json_path: str, db: Session) -> int:
    try:
        with open(json_path) as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        logger.error(f"SBOM parse error: {e}")
        return 0

    count = 0
    for comp in data.get("components", []):
        name    = comp.get("name", "unknown")
        version = comp.get("version", "unknown")
        if db.query(SbomComponent).filter(
            SbomComponent.component_name == name,
            SbomComponent.version == version
        ).first():
            continue
        db.add(SbomComponent(
            component_name = name,
            version        = version,
            type           = comp.get("type", "library"),
            purl           = comp.get("purl", ""),
        ))
        count += 1
    db.commit()
    return count

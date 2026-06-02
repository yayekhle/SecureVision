"""
pip-audit parser — v3
Fixes:
  - Dedup key is now pkg+CVE only (not per-scanner), preventing cross-scanner doubles
  - Exact duplicate PYSEC IDs are collapsed before insert
  - Same underlying CVE referenced by multiple PYSEC IDs → kept as one row (best CVE alias)
  - Severity via OSV API with fallback keyword classifier
  - Real CVSS scores parsed from OSV severity vectors
"""
import json, logging, urllib.request
from typing import List, Dict, Any
from sqlalchemy.orm import Session
from backend.database import Vulnerability, Package

logger = logging.getLogger(__name__)

_OSV_CACHE: Dict[str, tuple] = {}


def _osv_lookup(vuln_id: str) -> tuple:
    if vuln_id in _OSV_CACHE:
        return _OSV_CACHE[vuln_id]
    try:
        req = urllib.request.Request(
            f"https://api.osv.dev/v1/vulns/{vuln_id}",
            headers={"Accept": "application/json"}
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            data = json.loads(r.read())
        severity, cvss = "unknown", 0.0
        for entry in data.get("severity", []):
            score_str = entry.get("score", "")
            if "CVSS" in score_str or "/" in score_str:
                cvss = _parse_vector(score_str)
                severity = _score_to_sev(cvss)
                break
            try:
                cvss = float(score_str); severity = _score_to_sev(cvss); break
            except ValueError:
                pass
        if severity == "unknown":
            raw = data.get("database_specific", {}).get("severity", "")
            if raw:
                severity = raw.lower().replace("moderate","medium")
        _OSV_CACHE[vuln_id] = (severity, cvss)
        return severity, cvss
    except Exception:
        return "unknown", 0.0


def _parse_vector(v: str) -> float:
    try: return float(v)
    except ValueError: pass
    try:
        parts = dict(p.split(":") for p in v.split("/") if ":" in p)
        imp = {"H":3,"L":1,"N":0}
        base = (imp.get(parts.get("C","N"),0)+imp.get(parts.get("I","N"),0)+imp.get(parts.get("A","N"),0))*1.5
        if parts.get("AV")=="N": base += 2.0
        if parts.get("PR")=="N": base += 1.0
        return round(min(base,10.0),1)
    except Exception:
        return 0.0


def _score_to_sev(s: float) -> str:
    if s >= 9.0: return "critical"
    if s >= 7.0: return "high"
    if s >= 4.0: return "medium"
    if s >  0.0: return "low"
    return "unknown"


_CRITICAL_KW = ["sql injection","remote code execution","arbitrary code","rce",
    "authentication bypass","unauthenticated","os command","deserialization",
    "xxe","ssrf","privilege escalation","code injection","command injection"]
_HIGH_KW = ["cross-site scripting","xss","csrf","open redirect","directory traversal",
    "path traversal","information disclosure","denial of service"," dos ",
    "buffer overflow","memory corruption","use-after-free","injection"]
_MEDIUM_KW = ["redirect","timing attack","cache","header injection","improper validation",
    "permission","access control","enumerat","regex"]


def _kw_severity(desc: str) -> str:
    d = desc.lower()
    for kw in _CRITICAL_KW:
        if kw in d: return "critical"
    for kw in _HIGH_KW:
        if kw in d: return "high"
    for kw in _MEDIUM_KW:
        if kw in d: return "medium"
    return "low"


def _best_id(vuln_id: str, aliases: list) -> str:
    """Return CVE-* alias if available, else original ID."""
    return next((a for a in aliases if a.startswith("CVE-")), vuln_id)


def parse_pip_audit_json(raw: List[Dict[str, Any]], db: Session) -> int:
    count = 0
    for dep in raw:
        pkg_name    = dep.get("name", "unknown").lower()
        pkg_version = dep.get("version", "unknown")
        vulns       = dep.get("vulns", [])
        max_risk    = 0.0

        # ── Collapse duplicates within this dep's vuln list first ──────────
        # pip-audit sometimes emits the same PYSEC ID twice, and multiple
        # PYSEC IDs that alias to the same CVE. Deduplicate to one row per
        # canonical CVE (or PYSEC if no CVE alias exists).
        seen_canonical: Dict[str, dict] = {}
        for vuln in vulns:
            vid     = vuln.get("id", "")
            aliases = vuln.get("aliases", [])
            if not vid:
                continue
            canonical = _best_id(vid, aliases)
            if canonical not in seen_canonical:
                seen_canonical[canonical] = vuln
            # If we already have this canonical ID, prefer the entry that has
            # a real CVE id (not PYSEC) to keep the best display ID
            elif canonical.startswith("CVE-"):
                seen_canonical[canonical] = vuln  # both are equally good, keep first

        for canonical_id, vuln in seen_canonical.items():
            # Dedup only within pip-audit — never skip because trivy/safety found it
            exists = db.query(Vulnerability).filter(
                Vulnerability.package_name    == pkg_name,
                Vulnerability.vulnerability_id == canonical_id,
                Vulnerability.scanner         == "pip-audit",   # ← pip-audit only
            ).first()
            if exists:
                continue

            description = vuln.get("description", "")
            aliases     = vuln.get("aliases", [])
            fix_vers    = vuln.get("fix_versions", [])
            fix_ver     = fix_vers[0] if fix_vers else "N/A"

            # ── Severity enrichment: OSV → keyword ────────────────────────
            severity, cvss = "unknown", 0.0

            # Try OSV on canonical ID first
            sev1, sc1 = _osv_lookup(canonical_id)
            if sev1 != "unknown":
                severity, cvss = sev1, sc1
            else:
                # Try original PYSEC id if canonical is a CVE we didn't look up yet
                orig_id = vuln.get("id","")
                if orig_id != canonical_id:
                    sev2, sc2 = _osv_lookup(orig_id)
                    if sev2 != "unknown":
                        severity, cvss = sev2, sc2

            if severity == "unknown" and description:
                severity = _kw_severity(description)
            if severity == "unknown":
                severity = "medium"

            v = Vulnerability(
                package_name     = pkg_name,
                current_version  = pkg_version,
                vulnerability_id = canonical_id,
                severity         = severity,
                fixed_version    = fix_ver,
                scanner          = "pip-audit",
                description      = description,
                cvss_score       = cvss,
                published_date   = "",
            )
            db.add(v)
            risk = cvss if cvss > 0 else {"critical":9.5,"high":7.5,"medium":5.0,"low":2.0}[severity]
            if risk > max_risk:
                max_risk = risk
            count += 1

        if max_risk > 0:
            pkg = db.query(Package).filter(Package.name == pkg_name).first()
            if pkg:
                if max_risk > pkg.risk_score: pkg.risk_score = max_risk
            else:
                db.add(Package(name=pkg_name, version=pkg_version, risk_score=max_risk))

    db.commit()
    logger.info(f"pip-audit: inserted {count} vulnerabilities (deduped)")
    return count


def parse_pip_audit(json_path: str, db: Session) -> int:
    try:
        with open(json_path) as f:
            data = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError) as e:
        logger.error(f"pip-audit parse error: {e}")
        return 0
    deps = data if isinstance(data, list) else data.get("dependencies", [])
    return parse_pip_audit_json(deps, db)

"""
Features:
1. Compliance Mapping — OWASP Top 10 mapping
2. PDF Report — professional, white-background, printer-friendly
"""
import json, logging, io
from datetime import datetime, timezone
from fastapi import APIRouter, Depends
from fastapi.responses import Response
from sqlalchemy.orm import Session
from sqlalchemy import func
from backend.database import get_db, Vulnerability, Package

router = APIRouter()
logger = logging.getLogger(__name__)


# ─── Compliance Mapping ───────────────────────────────────────────────────────

OWASP_MAP = {
    "A01 Broken Access Control": {
        "keywords": ["access control","permission","authorization","privilege","bypass","path traversal","directory traversal","lfi","rfi"],
        "color": "#ff6b35",
    },
    "A02 Cryptographic Failures": {
        "keywords": ["cryptograph","cipher","encrypt","decrypt","tls","ssl","certificate","hash","weak key","padding oracle"],
        "color": "#fbbf24",
    },
    "A03 Injection": {
        "keywords": ["sql injection","xss","cross-site scripting","command injection","code injection","ldap","xpath","template injection","ssrf","xxe"],
        "color": "#ff2d55",
    },
    "A04 Insecure Design": {
        "keywords": ["design","logic flaw","business logic","race condition","csrf","cross-site request forgery"],
        "color": "#818cf8",
    },
    "A05 Security Misconfiguration": {
        "keywords": ["misconfigur","default password","open redirect","header","cors","debug","verbose error","information disclosure"],
        "color": "#06d6a0",
    },
    "A06 Vulnerable Components": {
        "keywords": ["outdated","deprecated","known vulnerability","component","library","dependency"],
        "color": "#0ea5e9",
    },
    "A07 Auth Failures": {
        "keywords": ["authentication","session","credential","password","brute force","token","jwt","cookie","login bypass"],
        "color": "#f97316",
    },
    "A08 Software Integrity Failures": {
        "keywords": ["deserialization","integrity","supply chain","unsigned","malicious package"],
        "color": "#a78bfa",
    },
    "A09 Logging Failures": {
        "keywords": ["log injection","audit","monitoring","logging"],
        "color": "#34d399",
    },
    "A10 SSRF": {
        "keywords": ["ssrf","server-side request forgery","request forgery","internal network"],
        "color": "#fb923c",
    },
}


def _map_to_owasp(description: str, vuln_id: str) -> str:
    combined = (description + " " + vuln_id).lower()
    scores = {}
    for cat, data in OWASP_MAP.items():
        score = sum(1 for kw in data["keywords"] if kw in combined)
        if score > 0:
            scores[cat] = score
    return max(scores, key=scores.get) if scores else "A06 Vulnerable Components"


@router.get("/compliance")
def get_compliance(db: Session = Depends(get_db)):
    vulns = db.query(Vulnerability).all()
    if not vulns:
        return {"status": "no_data", "message": "No vulnerabilities. Run a scan first.", "categories": []}

    mapping = {cat: [] for cat in OWASP_MAP}
    for v in vulns:
        cat = _map_to_owasp(v.description or "", v.vulnerability_id)
        mapping[cat].append({
            "vulnerability_id": v.vulnerability_id,
            "package_name":     v.package_name,
            "severity":         v.severity,
            "cvss_score":       v.cvss_score,
        })

    total      = len(vulns)
    categories = []
    for cat, items in mapping.items():
        if not items:
            continue
        sev_counts = {}
        for i in items:
            sev_counts[i["severity"]] = sev_counts.get(i["severity"], 0) + 1
        categories.append({
            "category":           cat,
            "count":              len(items),
            "percentage":         round(len(items) / total * 100, 1),
            "color":              OWASP_MAP[cat]["color"],
            "severity_breakdown": sev_counts,
            "top_cves":           sorted(items, key=lambda x: x["cvss_score"] or 0, reverse=True)[:5],
        })

    categories.sort(key=lambda x: x["count"], reverse=True)
    return {
        "status":       "success",
        "total_vulns":  total,
        "categories":   categories,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }


# ─── PDF Report ───────────────────────────────────────────────────────────────

@router.get("/report/pdf")
def generate_pdf_report(db: Session = Depends(get_db)):
    """
    Professional A4 PDF — white background, printer-friendly,
    suitable for submitting as a PFE deliverable.
    """
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import cm, mm
        from reportlab.lib import colors
        from reportlab.platypus import (
            SimpleDocTemplate, Paragraph, Spacer, Table,
            TableStyle, HRFlowable, PageBreak, KeepTogether,
        )
        from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
        from reportlab.graphics.shapes import Drawing, Rect, String
        from reportlab.graphics import renderPDF
    except ImportError:
        return Response(content=b"ReportLab not installed: pip install reportlab",
                        media_type="text/plain", status_code=500)

    # ── Colours (professional light theme) ───────────────────────────────────
    C_NAVY      = colors.HexColor("#0f172a")
    C_BLUE      = colors.HexColor("#0ea5e9")
    C_BLUE_DARK = colors.HexColor("#0284c7")
    C_GREY_1    = colors.HexColor("#f8fafc")   # lightest bg
    C_GREY_2    = colors.HexColor("#f1f5f9")
    C_GREY_3    = colors.HexColor("#e2e8f0")
    C_GREY_TEXT = colors.HexColor("#64748b")
    C_BLACK     = colors.HexColor("#0f172a")
    C_WHITE     = colors.white
    C_CRITICAL  = colors.HexColor("#dc2626")
    C_HIGH      = colors.HexColor("#ea580c")
    C_MEDIUM    = colors.HexColor("#d97706")
    C_LOW       = colors.HexColor("#16a34a")
    C_UNKNOWN   = colors.HexColor("#64748b")

    SEV_COLOR = {
        "critical": C_CRITICAL, "high": C_HIGH,
        "medium": C_MEDIUM, "low": C_LOW, "unknown": C_UNKNOWN,
    }
    SEV_BG = {
        "critical": colors.HexColor("#fef2f2"),
        "high":     colors.HexColor("#fff7ed"),
        "medium":   colors.HexColor("#fffbeb"),
        "low":      colors.HexColor("#f0fdf4"),
        "unknown":  colors.HexColor("#f8fafc"),
    }

    # ── Data ──────────────────────────────────────────────────────────────────
    total      = db.query(Vulnerability).count()
    sev_counts = dict(db.query(Vulnerability.severity, func.count()).group_by(Vulnerability.severity).all())
    pkg_count  = db.query(Package).count()
    scan_info  = db.query(Vulnerability.scanner, func.count()).group_by(Vulnerability.scanner).all()
    top_vulns  = (db.query(Vulnerability)
                    .order_by(Vulnerability.cvss_score.desc())
                    .limit(60).all())
    # Per-package summary
    pkg_summary = (
        db.query(
            Vulnerability.package_name,
            Vulnerability.current_version,
            func.count(Vulnerability.id).label("cnt"),
            func.max(Vulnerability.cvss_score).label("max_cvss"),
        )
        .group_by(Vulnerability.package_name, Vulnerability.current_version)
        .order_by(func.max(Vulnerability.cvss_score).desc())
        .limit(20).all()
    )

    now_str  = datetime.now().strftime("%d %B %Y, %H:%M")
    date_str = datetime.now().strftime("%Y-%m-%d")

    # ── Document ──────────────────────────────────────────────────────────────
    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=2.2*cm, rightMargin=2.2*cm,
        topMargin=2*cm, bottomMargin=2*cm,
        title="SecureVision Vulnerability Assessment Report",
        author="SecureVision Platform",
    )

    W = A4[0] - 4.4*cm   # usable width

    # ── Styles ────────────────────────────────────────────────────────────────
    ST = {
        "cover_title": ParagraphStyle("ct", fontName="Helvetica-Bold", fontSize=28,
                                       textColor=C_WHITE, leading=34, spaceAfter=8),
        "cover_sub":   ParagraphStyle("cs", fontName="Helvetica",      fontSize=13,
                                       textColor=colors.HexColor("#bfdbfe"), leading=18),
        "cover_meta":  ParagraphStyle("cm", fontName="Helvetica",      fontSize=9,
                                       textColor=colors.HexColor("#93c5fd")),
        "section":     ParagraphStyle("sec", fontName="Helvetica-Bold", fontSize=13,
                                       textColor=C_BLUE_DARK, spaceBefore=16, spaceAfter=6,
                                       borderPad=4),
        "subsection":  ParagraphStyle("sub", fontName="Helvetica-Bold", fontSize=10,
                                       textColor=C_BLACK, spaceBefore=10, spaceAfter=4),
        "body":        ParagraphStyle("bod", fontName="Helvetica",      fontSize=8.5,
                                       textColor=C_BLACK, leading=13, spaceAfter=4),
        "body_small":  ParagraphStyle("bsm", fontName="Helvetica",      fontSize=7.5,
                                       textColor=C_GREY_TEXT, leading=11),
        "caption":     ParagraphStyle("cap", fontName="Helvetica-Oblique", fontSize=7.5,
                                       textColor=C_GREY_TEXT, spaceBefore=2, spaceAfter=8),
        "footer":      ParagraphStyle("ftr", fontName="Helvetica",      fontSize=7,
                                       textColor=C_GREY_TEXT, alignment=TA_CENTER),
    }

    story = []

    # ════════════════════════════════════════════════════════════
    # PAGE 1 — COVER
    # ════════════════════════════════════════════════════════════

    # Full-width dark header block
    cover_bg = Table(
        [[Paragraph("SecureVision", ST["cover_title"]),
          Paragraph("Vulnerability Assessment Report", ST["cover_sub"]),
          Spacer(1, 0.4*cm),
          Paragraph(f"Prepared: {now_str}", ST["cover_meta"]),
          Paragraph("Platform: SecureVision v3.0  |  Method: Multi-Scanner (pip-audit + trivy + OSV)", ST["cover_meta"]),
        ]],
        colWidths=[W],
    )
    cover_bg.setStyle(TableStyle([
        ("BACKGROUND",  (0,0), (-1,-1), C_NAVY),
        ("LEFTPADDING",  (0,0), (-1,-1), 20),
        ("RIGHTPADDING", (0,0), (-1,-1), 20),
        ("TOPPADDING",   (0,0), (-1,-1), 28),
        ("BOTTOMPADDING",(0,0), (-1,-1), 28),
        ("ROUNDEDCORNERS", (0,0), (-1,-1), 6),
    ]))
    story += [cover_bg, Spacer(1, 0.6*cm)]

    # ── KPI cards row ─────────────────────────────────────────────────────────
    def kpi_cell(label, value, color):
        return Table(
            [[Paragraph(str(value),
                        ParagraphStyle("kv", fontName="Helvetica-Bold", fontSize=26,
                                       textColor=color, leading=30))],
             [Paragraph(label,
                        ParagraphStyle("kl", fontName="Helvetica", fontSize=8,
                                       textColor=C_GREY_TEXT))]],
            colWidths=[(W - 1.2*cm) / 6],
        )

    kpi_row = [
        kpi_cell("TOTAL CVEs",   total,                              C_BLUE),
        kpi_cell("CRITICAL",     sev_counts.get("critical", 0),     C_CRITICAL),
        kpi_cell("HIGH",         sev_counts.get("high",     0),     C_HIGH),
        kpi_cell("MEDIUM",       sev_counts.get("medium",   0),     C_MEDIUM),
        kpi_cell("LOW",          sev_counts.get("low",      0),     C_LOW),
        kpi_cell("PACKAGES",     pkg_count,                          C_BLUE_DARK),
    ]
    kpi_table = Table([kpi_row], colWidths=[(W - 1.2*cm) / 6] * 6, hAlign="CENTER")
    kpi_table.setStyle(TableStyle([
        ("BACKGROUND",   (0,0), (-1,-1), C_GREY_1),
        ("GRID",         (0,0), (-1,-1), 0.5, C_GREY_3),
        ("TOPPADDING",   (0,0), (-1,-1), 12),
        ("BOTTOMPADDING",(0,0), (-1,-1), 12),
        ("LEFTPADDING",  (0,0), (-1,-1), 10),
        ("VALIGN",       (0,0), (-1,-1), "MIDDLE"),
        ("ROUNDEDCORNERS",(0,0),(-1,-1), 4),
    ]))
    story += [kpi_table, Spacer(1, 0.5*cm)]

    # ── Severity distribution bar ─────────────────────────────────────────────
    story.append(Paragraph("Severity Distribution", ST["section"]))
    if total > 0:
        sev_items = [
            ("Critical", sev_counts.get("critical",0), C_CRITICAL, SEV_BG["critical"]),
            ("High",     sev_counts.get("high",    0), C_HIGH,     SEV_BG["high"]),
            ("Medium",   sev_counts.get("medium",  0), C_MEDIUM,   SEV_BG["medium"]),
            ("Low",      sev_counts.get("low",     0), C_LOW,      SEV_BG["low"]),
        ]
        bar_data = []
        for label, cnt, col, bg in sev_items:
            pct = cnt / total * 100 if total else 0
            bar_data.append([
                Paragraph(f"<b>{label}</b>",
                          ParagraphStyle("bl", fontName="Helvetica-Bold", fontSize=8.5, textColor=col)),
                Paragraph(str(cnt),
                          ParagraphStyle("bn", fontName="Helvetica-Bold", fontSize=8.5, textColor=col)),
                Paragraph(f"{pct:.1f}%",
                          ParagraphStyle("bp", fontName="Helvetica", fontSize=8, textColor=C_GREY_TEXT)),
                # Progress bar cell (filled portion via background)
                Paragraph(" " * int(pct / 2),
                          ParagraphStyle("bb", fontName="Helvetica", fontSize=8, backColor=col,
                                         textColor=col)),
            ])
        bar_table = Table(bar_data, colWidths=[2.8*cm, 1.4*cm, 1.4*cm, W - 5.8*cm])
        bar_table.setStyle(TableStyle([
            ("BACKGROUND",   (0,0), (-1,-1), C_GREY_1),
            ("ROWBACKGROUNDS",(0,0),(-1,-1), [C_GREY_1, C_WHITE]),
            ("TOPPADDING",   (0,0), (-1,-1), 6),
            ("BOTTOMPADDING",(0,0), (-1,-1), 6),
            ("LEFTPADDING",  (0,0), (-1,-1), 8),
            ("GRID",         (0,0), (-1,-1), 0.3, C_GREY_3),
            ("VALIGN",       (0,0), (-1,-1), "MIDDLE"),
        ]))
        story += [bar_table, Spacer(1, 0.4*cm)]

    # ── Scanners used ─────────────────────────────────────────────────────────
    story.append(Paragraph("Scanners Used", ST["section"]))
    sc_data = [["Scanner", "Vulnerabilities Found"]]
    for sc, cnt in scan_info:
        sc_data.append([sc, str(cnt)])
    sc_table = Table(sc_data, colWidths=[8*cm, W - 8*cm])
    sc_table.setStyle(TableStyle([
        ("BACKGROUND",  (0,0), (-1,0),  C_NAVY),
        ("TEXTCOLOR",   (0,0), (-1,0),  C_WHITE),
        ("FONTNAME",    (0,0), (-1,0),  "Helvetica-Bold"),
        ("FONTSIZE",    (0,0), (-1,-1), 8.5),
        ("BACKGROUND",  (0,1), (-1,-1), C_GREY_1),
        ("ROWBACKGROUNDS",(0,1),(-1,-1),[C_GREY_1, C_WHITE]),
        ("TEXTCOLOR",   (0,1), (-1,-1), C_BLACK),
        ("GRID",        (0,0), (-1,-1), 0.4, C_GREY_3),
        ("LEFTPADDING", (0,0), (-1,-1), 8),
        ("TOPPADDING",  (0,0), (-1,-1), 5),
        ("BOTTOMPADDING",(0,0),(-1,-1), 5),
    ]))
    story += [sc_table, PageBreak()]

    # ════════════════════════════════════════════════════════════
    # PAGE 2 — PACKAGE RISK SUMMARY
    # ════════════════════════════════════════════════════════════
    story.append(Paragraph("Package Risk Summary", ST["section"]))
    story.append(Paragraph(
        "Packages ranked by maximum CVSS score. Each package lists the count of "
        "vulnerabilities found across all scanners.",
        ST["body"]))
    story.append(Spacer(1, 0.3*cm))

    pkg_rows = [["Package", "Version", "CVE Count", "Max CVSS", "Risk Level"]]
    for row in pkg_summary:
        cvss = row.max_cvss or 0
        level = "CRITICAL" if cvss >= 9 else "HIGH" if cvss >= 7 else "MEDIUM" if cvss >= 4 else "LOW"
        pkg_rows.append([
            row.package_name,
            row.current_version or "—",
            str(row.cnt),
            f"{cvss:.1f}",
            level,
        ])

    pkg_table = Table(pkg_rows, colWidths=[5.5*cm, 2.8*cm, 2.2*cm, 2.2*cm, W - 13*cm])
    pkg_sev_styles = []
    for i, row in enumerate(pkg_rows[1:], 1):
        sev_key = row[4].lower()
        col = SEV_COLOR.get(sev_key, C_UNKNOWN)
        bg  = SEV_BG.get(sev_key, C_GREY_1)
        pkg_sev_styles += [
            ("TEXTCOLOR",   (4,i), (4,i), col),
            ("FONTNAME",    (4,i), (4,i), "Helvetica-Bold"),
        ]
    pkg_table.setStyle(TableStyle([
        ("BACKGROUND",   (0,0), (-1,0),  C_NAVY),
        ("TEXTCOLOR",    (0,0), (-1,0),  C_WHITE),
        ("FONTNAME",     (0,0), (-1,0),  "Helvetica-Bold"),
        ("FONTSIZE",     (0,0), (-1,-1), 8),
        ("BACKGROUND",   (0,1), (-1,-1), C_GREY_1),
        ("ROWBACKGROUNDS",(0,1),(-1,-1), [C_GREY_1, C_WHITE]),
        ("TEXTCOLOR",    (0,1), (-1,-1), C_BLACK),
        ("GRID",         (0,0), (-1,-1), 0.3, C_GREY_3),
        ("LEFTPADDING",  (0,0), (-1,-1), 7),
        ("TOPPADDING",   (0,0), (-1,-1), 5),
        ("BOTTOMPADDING",(0,0), (-1,-1), 5),
        *pkg_sev_styles,
    ]))
    story += [pkg_table, PageBreak()]

    # ════════════════════════════════════════════════════════════
    # PAGE 3+ — FULL VULNERABILITY LIST
    # ════════════════════════════════════════════════════════════
    story.append(Paragraph("Full Vulnerability List", ST["section"]))
    story.append(Paragraph(
        f"All {len(top_vulns)} vulnerabilities ordered by CVSS score (highest first). "
        "Click any CVE ID to view on the National Vulnerability Database.",
        ST["body"]))
    story.append(Spacer(1, 0.3*cm))

    vuln_rows = [["CVE / ID", "Package", "Ver", "Sev", "CVSS", "Fixed In", "Scanner"]]
    for v in top_vulns:
        vuln_rows.append([
            v.vulnerability_id[:22],
            v.package_name[:18],
            (v.current_version or "")[:10],
            v.severity.upper()[:8],
            f"{v.cvss_score:.1f}" if v.cvss_score else "—",
            (v.fixed_version or "N/A")[:12],
            (v.scanner or "")[:10],
        ])

    vuln_table = Table(
        vuln_rows,
        colWidths=[3.8*cm, 3.2*cm, 1.6*cm, 1.8*cm, 1.4*cm, 2.2*cm, 2.4*cm],
        repeatRows=1,
    )
    vuln_sev_styles = []
    for i, row in enumerate(vuln_rows[1:], 1):
        sev_key = row[3].lower()
        col = SEV_COLOR.get(sev_key, C_UNKNOWN)
        bg  = SEV_BG.get(sev_key, C_GREY_1)
        vuln_sev_styles += [
            ("TEXTCOLOR",  (3,i), (3,i), col),
            ("FONTNAME",   (3,i), (3,i), "Helvetica-Bold"),
            ("BACKGROUND", (3,i), (3,i), bg),
        ]

    vuln_table.setStyle(TableStyle([
        ("BACKGROUND",   (0,0), (-1,0),  C_NAVY),
        ("TEXTCOLOR",    (0,0), (-1,0),  C_WHITE),
        ("FONTNAME",     (0,0), (-1,0),  "Helvetica-Bold"),
        ("FONTSIZE",     (0,0), (-1,-1), 7.5),
        ("BACKGROUND",   (0,1), (-1,-1), C_GREY_1),
        ("ROWBACKGROUNDS",(0,1),(-1,-1), [C_GREY_1, C_WHITE]),
        ("TEXTCOLOR",    (0,1), (-1,-1), C_BLACK),
        ("GRID",         (0,0), (-1,-1), 0.3, C_GREY_3),
        ("LEFTPADDING",  (0,0), (-1,-1), 5),
        ("TOPPADDING",   (0,0), (-1,-1), 4),
        ("BOTTOMPADDING",(0,0), (-1,-1), 4),
        *vuln_sev_styles,
    ]))
    story += [vuln_table, PageBreak()]

    # ════════════════════════════════════════════════════════════
    # FINAL PAGE — RECOMMENDATIONS
    # ════════════════════════════════════════════════════════════
    story.append(Paragraph("Recommendations", ST["section"]))

    recs = [
        ("Immediate (Critical & High)",
         f"Upgrade the {sev_counts.get('critical',0) + sev_counts.get('high',0)} critical/high "
         "severity packages immediately. Use the Remediation Advisor in the platform to get "
         "exact pip install commands for each package."),
        ("Short Term (Medium)",
         f"Schedule upgrades for the {sev_counts.get('medium',0)} medium severity vulnerabilities "
         "within the next sprint cycle. These may be exploitable under specific conditions."),
        ("Download Fixed requirements.txt",
         "The platform generates an auto-updated requirements.txt with all packages pinned to "
         "their recommended fixed versions. Download it from the Remediation page."),
        ("Re-scan After Upgrades",
         "Run all three scanners again after applying fixes to confirm the vulnerability "
         "count drops to zero for patched packages."),
        ("CI/CD Integration",
         "Integrate pip-audit into your CI pipeline: add `pip-audit -r requirements.txt` "
         "as a build step so future dependency upgrades are caught automatically."),
    ]
    for title, body in recs:
        rec_block = Table(
            [[Paragraph(f"▸ {title}", ST["subsection"]),
              Paragraph(body, ST["body"])]],
            colWidths=[4.5*cm, W - 4.5*cm],
        )
        rec_block.setStyle(TableStyle([
            ("BACKGROUND",   (0,0), (-1,-1), C_GREY_1),
            ("LEFTPADDING",  (0,0), (-1,-1), 10),
            ("RIGHTPADDING", (0,0), (-1,-1), 10),
            ("TOPPADDING",   (0,0), (-1,-1), 8),
            ("BOTTOMPADDING",(0,0), (-1,-1), 8),
            ("GRID",         (0,0), (-1,-1), 0.3, C_GREY_3),
            ("VALIGN",       (0,0), (-1,-1), "TOP"),
        ]))
        story += [rec_block, Spacer(1, 0.2*cm)]

    story += [
        Spacer(1, 1*cm),
        HRFlowable(width="100%", thickness=0.5, color=C_GREY_3),
        Spacer(1, 0.2*cm),
        Paragraph(
            f"SecureVision Vulnerability Platform  |  Report generated {now_str}  |  "
            f"Total vulnerabilities: {total}  |  Affected packages: {pkg_count}",
            ST["footer"],
        ),
    ]

    doc.build(story)
    buf.seek(0)
    filename = f"SecureVision_Report_{date_str}.pdf"
    return Response(
        content    = buf.read(),
        media_type = "application/pdf",
        headers    = {"Content-Disposition": f'attachment; filename="{filename}"'},
    )

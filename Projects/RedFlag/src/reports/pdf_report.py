#!/usr/bin/env python3
"""
RedFlag PDF Report Generator.
Generates PDF threat exposure reports via HTML→PDF conversion.
Tries weasyprint first, falls back to reportlab, degrades gracefully to HTML.
"""
import os
import sqlite3
from datetime import datetime, timezone
from typing import Optional

from logging_config import get_logger

log = get_logger("reports.pdf")

DB_PATH = os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db")

# ── Backend Detection ───────────────────────────────────────────────────
def _get_backend() -> Optional[tuple]:
    """Find the best available PDF backend."""
    for backend in ["weasyprint", "pdfkit", "reportlab"]:
        try:
            if backend == "weasyprint":
                import weasyprint
                return ("weasyprint", weasyprint)
            elif backend == "pdfkit":
                import pdfkit
                return ("pdfkit", pdfkit)
            elif backend == "reportlab":
                return ("reportlab", None)
        except ImportError:
            continue
    return None


# ── DB Helpers ───────────────────────────────────────────────────────────
def _query_db(query: str, params=()) -> list:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(query, params)
    rows = cur.fetchall()
    conn.close()
    return [dict(r) for r in rows]


# ── ReportLab Fallback ────────────────────────────────────────────────────
def _generate_reportlab_pdf(output_path: str) -> str:
    """Fallback PDF generator using ReportLab."""
    from reportlab.lib.pagesizes import letter
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        HRFlowable,
    )
    from reportlab.lib import colors

    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        leftMargin=50, rightMargin=50,
        topMargin=50, bottomMargin=50,
    )

    styles = {
        "title": Paragraph.Style(
            "title", fontSize=24, textColor=colors.HexColor("#818cf8"),
            spaceAfter=12, fontName="Helvetica-Bold",
        ),
        "h2": Paragraph.Style(
            "h2", fontSize=14, textColor=colors.HexColor("#818cf8"),
            spaceBefore=16, spaceAfter=6, fontName="Helvetica-Bold",
        ),
        "body": Paragraph.Style(
            "body", fontSize=10, textColor=colors.HexColor("#e2e8f0"),
            leading=14, fontName="Helvetica",
        ),
        "small": Paragraph.Style(
            "small", fontSize=8, textColor=colors.HexColor("#64748b"),
            leading=10, fontName="Helvetica",
        ),
    }

    story = []

    # Title block
    story.append(Paragraph("RedFlag", styles["title"]))
    story.append(Paragraph("Threat Exposure Report", styles["title"]))
    story.append(Spacer(1, 8))
    story.append(HRFlowable(width="100%", thickness=1, color=colors.HexColor("#1e293b")))
    story.append(Spacer(1, 16))

    ts = datetime.now(timezone.utc).isoformat(timespec="minutes")
    story.append(Paragraph(f"Generated: {ts} UTC", styles["small"]))
    story.append(Spacer(1, 24))

    # Summary metrics
    total = _query_db("SELECT COUNT(*) as cnt FROM monitored_entries WHERE active=1")[0]["cnt"] or 0
    a = _query_db(
        "SELECT COUNT(*) as total, "
        "SUM(CASE WHEN resolved=0 THEN 1 ELSE 0 END) as unresolved FROM alerts"
    )[0]
    total_alerts = a.get("total", 0)
    unresolved = a.get("unresolved", 0)
    by_sev = {r["severity"]: r["cnt"] for r in _query_db(
        "SELECT severity, COUNT(*) as cnt FROM alerts WHERE resolved=0 GROUP BY severity"
    )}

    story.append(Paragraph("Executive Summary", styles["h2"]))
    metrics_data = [
        ["Monitored Entries", "Total Alerts", "Unresolved", "Critical", "High"],
        [str(total), str(total_alerts), str(unresolved),
         str(by_sev.get("CRITICAL", 0)), str(by_sev.get("HIGH", 0))],
    ]
    t = Table(metrics_data, colWidths=[100, 100, 100, 80, 80])
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#64748b")),
        ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE", (0, 0), (-1, -1), 12),
        ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#0f172a")),
        ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#1e293b")),
        ("TOPPADDING", (0, 0), (-1, -1), 8),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
    ]))
    story.append(t)
    story.append(Spacer(1, 24))

    # Alerts table
    alerts = _query_db(
        "SELECT * FROM alerts WHERE resolved=0 ORDER BY severity DESC, created_at DESC LIMIT 50"
    )
    if alerts:
        story.append(Paragraph("Active Alerts", styles["h2"]))
        rows = [["ID", "Severity", "Type", "Message", "Count"]]
        for r in alerts:
            rows.append([
                str(r["id"]),
                r["severity"],
                r["alert_type"][:30],
                r["message"][:50],
                str(r.get("occurrence_count", 1)),
            ])
        t = Table(rows, colWidths=[40, 70, 120, 180, 40])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1e293b")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#64748b")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("ALIGN", (0, 0), (-1, -1), "LEFT"),
            ("BACKGROUND", (0, 1), (-1, -1), colors.HexColor("#0f172a")),
            ("TEXTCOLOR", (0, 1), (-1, -1), colors.HexColor("#cbd5e1")),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#1e293b")),
            ("TOPPADDING", (0, 0), (-1, -1), 6),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
        ]))
        story.append(t)

    # Footer
    story.append(Spacer(1, 30))
    story.append(HRFlowable(width="100%", thickness=0.5, color=colors.HexColor("#1e293b")))
    story.append(Spacer(1, 6))
    story.append(Paragraph(
        "Generated by RedFlag · MITHRIL Security Cooperative · mithril.security",
        styles["small"],
    ))

    doc.build(story)
    return output_path


# ── Main PDF Generator ───────────────────────────────────────────────────
def generate_pdf_report(output_path: str = "redflag-report.pdf") -> str:
    """
    Generate a PDF threat report.
    Priority: weasyprint (best quality) → pdfkit → reportlab → HTML fallback.
    """
    log.info(f"Generating PDF report: {output_path}")

    backend = _get_backend()

    if backend and backend[0] == "weasyprint":
        import weasyprint
        from reports.html_report import generate_html_report as _generate_html
        html_path = output_path.replace(".pdf", ".html")
        _generate_html(html_path)
        doc = weasyprint.HTML(filename=html_path)
        doc.write_pdf(output_path)
        log.info(f"PDF written via weasyprint: {output_path}")

    elif backend and backend[0] == "pdfkit":
        import pdfkit
        from reports.html_report import generate_html_report as _generate_html
        html_path = output_path.replace(".pdf", ".html")
        _generate_html(html_path)
        pdfkit.from_file(html_path, output_path)
        log.info(f"PDF written via pdfkit: {output_path}")

    elif backend and backend[0] == "reportlab":
        try:
            _generate_reportlab_pdf(output_path)
            log.info(f"PDF written via reportlab: {output_path}")
        except ImportError:
            log.warning("reportlab not fully available, falling back to HTML")
            from reports.html_report import generate_html_report as _generate_html
            output_path = _generate_html(output_path.replace(".pdf", ".html"))
            log.info(f"HTML report as fallback: {output_path}")

    else:
        log.warning("No PDF backend (weasyprint/pdfkit/reportlab). Generating HTML instead.")
        from reports.html_report import generate_html_report as _generate_html
        output_path = _generate_html(output_path.replace(".pdf", ".html"))
        log.info(f"HTML report as fallback: {output_path}")

    return output_path

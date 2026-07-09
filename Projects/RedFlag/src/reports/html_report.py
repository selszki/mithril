#!/usr/bin/env python3
"""
RedFlag HTML Report Generator.
Generates self-contained HTML threat exposure reports.
"""
import os
import sqlite3
from datetime import datetime, timezone
from typing import Optional

from logging_config import get_logger

log = get_logger("reports.html")

DB_PATH = os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db")


def _query_db(query: str, params=()) -> list:
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(query, params)
    rows = cur.fetchall()
    conn.close()
    return [dict(r) for r in rows]


def _severity_badge(severity: str) -> str:
    colors = {
        "CRITICAL": "#dc2626",
        "HIGH": "#ea580c",
        "MEDIUM": "#ca8a04",
        "LOW": "#16a34a",
    }
    color = colors.get(severity, "#6b7280")
    return f'<span style="background:{color};color:#fff;padding:2px 8px;border-radius:4px;font-size:11px">{severity}</span>'


def _score_color(score: int) -> str:
    if score >= 80:
        return "#dc2626"
    elif score >= 60:
        return "#ea580c"
    elif score >= 40:
        return "#ca8a04"
    else:
        return "#16a34a"


def _generate_header() -> str:
    ts = datetime.now(timezone.utc).isoformat(timespec="minutes")
    return f"""
    <header>
        <div class="logo">
            <svg width="24" height="24" viewBox="0 0 24 24" fill="none">
                <path d="M12 2L3 7v5c0 5.5 3.8 10.7 9 12 5.2-1.3 9-6.5 9-12V7L12 2z" fill="#6366f1"/>
                <path d="M9 12l2 2 4-4" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
            </svg>
            <strong>RedFlag</strong> Threat Report
        </div>
        <div class="meta">
            Generated: {ts} UTC<br>
            <span class="tag">MITHRIL Security Cooperative</span>
        </div>
    </header>
    """


def _executive_summary() -> str:
    entries = _query_db("SELECT COUNT(*) as cnt FROM monitored_entries WHERE active=1")
    total_entries = entries[0]["cnt"] if entries else 0

    alerts = _query_db(
        "SELECT COUNT(*) as total, "
        "SUM(CASE WHEN resolved=0 THEN 1 ELSE 0 END) as unresolved "
        "FROM alerts"
    )
    a = alerts[0] if alerts else {}
    total_alerts = a.get("total", 0)
    unresolved = a.get("unresolved", 0)

    critical = _query_db(
        "SELECT COUNT(*) as cnt FROM alerts WHERE severity='CRITICAL' AND resolved=0"
    )
    high = _query_db(
        "SELECT COUNT(*) as cnt FROM alerts WHERE severity='HIGH' AND resolved=0"
    )

    score = 0
    if total_entries > 0:
        # Rough score based on alerts per entry
        score = min(100, int((unresolved / max(1, total_entries)) * 100))

    score_color = _score_color(score)

    return f"""
    <section class="executive-summary">
        <h2>Executive Summary</h2>
        <div class="score-card" style="border-left:6px solid {score_color}">
            <div class="score-number" style="color:{score_color}">{score}</div>
            <div class="score-label">Threat Score</div>
        </div>
        <div class="metrics-grid">
            <div class="metric">
                <div class="metric-value">{total_entries}</div>
                <div class="metric-label">Monitored Entries</div>
            </div>
            <div class="metric">
                <div class="metric-value">{total_alerts}</div>
                <div class="metric-label">Total Alerts</div>
            </div>
            <div class="metric">
                <div class="metric-value">{unresolved}</div>
                <div class="metric-label">Unresolved Alerts</div>
            </div>
            <div class="metric">
                <div class="metric-value">{critical[0]['cnt'] if critical else 0}</div>
                <div class="metric-label">Critical</div>
            </div>
            <div class="metric">
                <div class="metric-value">{high[0]['cnt'] if high else 0}</div>
                <div class="metric-label">High</div>
            </div>
        </div>
    </section>
    """


def _monitored_entries_section() -> str:
    rows = _query_db(
        "SELECT * FROM monitored_entries WHERE active=1 ORDER BY threat_score DESC LIMIT 50"
    )
    if not rows:
        return "<section><h2>Monitored Entries</h2><p>No entries being monitored.</p></section>"

    lines = []
    for r in rows:
        score = r.get("threat_score", 0)
        score_color = _score_color(score)
        level = r.get("exposure_level", "LOW")
        last = r.get("last_scan", "never")
        if isinstance(last, str):
            last = last[:19]
        elif hasattr(last, "isoformat"):
            last = last.isoformat()[:19]
        lines.append(f"""
        <tr>
            <td>{r['email']}</td>
            <td>{r.get('domain','')}</td>
            <td style="color:{score_color};font-weight:700">{score}</td>
            <td>{_severity_badge(level)}</td>
            <td>{last}</td>
        </tr>""")

    return f"""
    <section>
        <h2>Monitored Entries</h2>
        <table>
            <thead>
                <tr><th>Email</th><th>Domain</th><th>Score</th><th>Level</th><th>Last Scan</th></tr>
            </thead>
            <tbody>{''.join(lines)}</tbody>
        </table>
    </section>
    """


def _alerts_section() -> str:
    rows = _query_db(
        "SELECT * FROM alerts WHERE resolved=0 ORDER BY severity DESC, created_at DESC LIMIT 100"
    )
    if not rows:
        return "<section><h2>Active Alerts</h2><p>No active alerts.</p></section>"

    lines = []
    for r in rows:
        sev = r.get("severity", "?")
        when = r.get("created_at", "")
        when = when[:19] if isinstance(when, str) else "?"
        lines.append(f"""
        <tr>
            <td>{r['id']}</td>
            <td>{_severity_badge(sev)}</td>
            <td>{r.get('alert_type','')}</td>
            <td>{r.get('message','')[:60]}</td>
            <td>{r.get('occurrence_count', 1)}</td>
            <td>{when}</td>
        </tr>""")

    return f"""
    <section>
        <h2>Active Alerts</h2>
        <table>
            <thead>
                <tr><th>ID</th><th>Severity</th><th>Type</th><th>Message</th><th>Count</th><th>When</th></tr>
            </thead>
            <tbody>{''.join(lines)}</tbody>
        </table>
    </section>
    """


def _scan_history_section() -> str:
    rows = _query_db(
        "SELECT * FROM scan_history ORDER BY scanned_at DESC LIMIT 30"
    )
    if not rows:
        return ""

    lines = []
    for r in rows:
        score = r.get("threat_score", 0)
        score_color = _score_color(score)
        when = r.get("scanned_at", "")[:19]
        lines.append(f"""
        <tr>
            <td>{r.get('email','')}</td>
            <td>{r.get('scan_type','')}</td>
            <td style="color:{score_color}">{score}</td>
            <td>{when}</td>
        </tr>""")

    return f"""
    <section>
        <h2>Recent Scan History</h2>
        <table>
            <thead>
                <tr><th>Email</th><th>Scan Type</th><th>Score</th><th>When</th></tr>
            </thead>
            <tbody>{''.join(lines)}</tbody>
        </table>
    </section>
    """


MITHRIL_CSS = """
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body { font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
           background: #0f1117; color: #e2e8f0; font-size: 14px; line-height: 1.6; }
    .container { max-width: 1100px; margin: 0 auto; padding: 24px; }
    header { display: flex; justify-content: space-between; align-items: center;
             border-bottom: 1px solid #1e293b; padding-bottom: 16px; margin-bottom: 24px; }
    .logo { font-size: 18px; display: flex; align-items: center; gap: 8px; }
    .logo strong { color: #818cf8; }
    .meta { text-align: right; font-size: 12px; color: #64748b; }
    .tag { background: #1e293b; color: #818cf8; padding: 2px 8px; border-radius: 4px; font-size: 11px; }
    section { background: #1e293b; border-radius: 8px; padding: 20px; margin-bottom: 20px; }
    h2 { color: #818cf8; font-size: 16px; margin-bottom: 16px; border-bottom: 1px solid #334155; padding-bottom: 8px; }
    .score-card { background: #0f172a; border-radius: 8px; padding: 20px; text-align: center; margin-bottom: 16px; }
    .score-number { font-size: 64px; font-weight: 800; line-height: 1; }
    .score-label { font-size: 12px; color: #64748b; text-transform: uppercase; letter-spacing: 1px; margin-top: 4px; }
    .metrics-grid { display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; }
    .metric { background: #0f172a; border-radius: 6px; padding: 12px; text-align: center; }
    .metric-value { font-size: 28px; font-weight: 700; color: #e2e8f0; }
    .metric-label { font-size: 11px; color: #64748b; text-transform: uppercase; letter-spacing: 0.5px; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th { text-align: left; color: #64748b; font-size: 11px; text-transform: uppercase; letter-spacing: 0.5px;
         padding: 8px 12px; border-bottom: 1px solid #334155; }
    td { padding: 10px 12px; border-bottom: 1px solid #1e293b; color: #cbd5e1; }
    tr:last-child td { border-bottom: none; }
    tr:hover td { background: #0f172a; }
    footer { text-align: center; color: #475569; font-size: 12px; padding: 20px;
             border-top: 1px solid #1e293b; margin-top: 24px; }
    footer a { color: #6366f1; text-decoration: none; }
"""


def generate_html_report(output_path: str = "redflag-report.html") -> str:
    """Generate a self-contained HTML threat report."""
    log.info(f"Generating HTML report: {output_path}")
    body = (
        _generate_header()
        + _executive_summary()
        + _monitored_entries_section()
        + _alerts_section()
        + _scan_history_section()
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>RedFlag Threat Report</title>
    <style>{MITHRIL_CSS}</style>
</head>
<body>
    <div class="container">
        {body}
    </div>
    <footer>
        Generated by <strong>RedFlag</strong> · MITHRIL Security Cooperative · 
        <a href="https://mithril.security">mithril.security</a>
    </footer>
</body>
</html>"""

    with open(output_path, "w") as f:
        f.write(html)

    log.info(f"Report written to {output_path}")
    return output_path

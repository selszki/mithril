#!/usr/bin/env python3
"""
RedFlag Dashboard Routes
FastAPI endpoints for the personal threat monitor dashboard.
"""
import os, sqlite3
from datetime import datetime, timezone
from typing import Optional
from fastapi import FastAPI, HTTPException, Query
from pydantic import Field

from models import (
    MonitorEntry, MonitorEntryCreate, Alert, AlertCreate,
    DashboardSummary, ScanHistoryEntry, ApiResponse,
    FullScanResult, BreachResult, HIBPResult, DarkWebResult,
    DNSScanResult, PhishingResult, ExposureLevel, AlertSeverity,
    AlertType, ScanType,
)


DB_PATH = os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db")


def get_db_summary() -> DashboardSummary:
    """Compute dashboard summary from DB."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) as total, active FROM monitored_entries WHERE active=1 GROUP BY active")
    row = cur.fetchone()
    total_monitored = row["total"] if row else 0

    cur.execute(
        "SELECT exposure_level, COUNT(*) as count FROM monitored_entries WHERE active=1 GROUP BY exposure_level"
    )
    by_level = {r["exposure_level"]: r["count"] for r in cur.fetchall()}

    cur.execute(
        "SELECT COUNT(*) as total, SUM(CASE WHEN resolved=0 THEN 1 ELSE 0 END) as unresolved FROM alerts"
    )
    alert_row = cur.fetchone()
    total_alerts = alert_row["total"] if alert_row else 0
    unresolved_alerts = alert_row["unresolved"] if alert_row else 0

    conn.close()

    return DashboardSummary(
        total_monitored=total_monitored,
        critical=by_level.get("CRITICAL", 0),
        high=by_level.get("HIGH", 0),
        medium=by_level.get("MEDIUM", 0),
        low=by_level.get("LOW", 0),
        total_alerts=total_alerts,
        unresolved_alerts=unresolved_alerts,
    )


def list_monitored_entries(
    page: int = 1,
    page_size: int = 20,
    exposure_filter: Optional[str] = None,
    sort_by: str = "threat_score",
    sort_order: str = "desc",
) -> list[MonitorEntry]:
    """List monitored entries with pagination and filtering."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    # Safe allowlist — no string interpolation
    sort_col = {"threat_score": "threat_score", "last_scan": "last_scan", "created_at": "created_at", "email": "email"}.get(sort_by, "threat_score")
    order_dir = "DESC" if sort_order.lower() == "desc" else "ASC"
    order_clause = f"{sort_col} {order_dir}"

    if exposure_filter:
        cur.execute(
            f"SELECT * FROM monitored_entries WHERE active=1 AND exposure_level=? ORDER BY {order_clause} LIMIT ? OFFSET ?",
            (exposure_filter.upper(), page_size, (page - 1) * page_size),
        )
    else:
        cur.execute(
            f"SELECT * FROM monitored_entries WHERE active=1 ORDER BY {order_clause} LIMIT ? OFFSET ?",
            (page_size, (page - 1) * page_size),
        )

    rows = cur.fetchall()
    cur.execute("SELECT COUNT(*) FROM monitored_entries WHERE active=1")
    total = cur.fetchone()[0]
    conn.close()

    return {
        "items": [dict(r) for r in rows],
        "total": total,
        "page": page,
        "page_size": page_size,
    }


def get_entry_history(email: str, limit: int = 10) -> list[ScanHistoryEntry]:
    """Get scan history for a monitored entry."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM scan_history WHERE email=? ORDER BY scanned_at DESC LIMIT ?",
        (email, limit),
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def list_alerts(
    entry_id: Optional[int] = None,
    resolved: Optional[bool] = None,
    severity: Optional[str] = None,
    limit: int = 50,
) -> list[Alert]:
    """List alerts with optional filters."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    conditions = []
    params = []
    if entry_id is not None:
        conditions.append("entry_id = ?")
        params.append(entry_id)
    if resolved is not None:
        conditions.append("resolved = ?")
        params.append(1 if resolved else 0)
    if severity:
        conditions.append("severity = ?")
        params.append(severity.upper())

    where = " AND ".join(conditions) if conditions else "1=1"
    cur.execute(
        f"SELECT * FROM alerts WHERE {where} ORDER BY created_at DESC LIMIT ?",
        (*params, limit),
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def resolve_alert(alert_id: int) -> dict:
    """Mark an alert as resolved."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("UPDATE alerts SET resolved=1 WHERE id=?", (alert_id,))
    conn.commit()
    affected = cur.rowcount
    conn.close()
    return {"status": "resolved" if affected else "not_found", "alert_id": alert_id}


def resolve_all_alerts(entry_id: int) -> dict:
    """Resolve all alerts for a given entry."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("UPDATE alerts SET resolved=1 WHERE entry_id=?", (entry_id,))
    conn.commit()
    affected = cur.rowcount
    conn.close()
    return {"status": "resolved", "entry_id": entry_id, "count": affected}


def get_exposure_timeline(email: str, days: int = 30) -> list[dict]:
    """Get threat score history for graphing over time."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(
        "SELECT DATE(scanned_at) as date, MAX(threat_score) as max_score, AVG(threat_score) as avg_score "
        "FROM scan_history WHERE email=? AND scanned_at >= date('now', ?) "
        "GROUP BY DATE(scanned_at) ORDER BY date",
        (email, f"-{days} days"),
    )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return rows


def get_top_risks(email: str = "", limit: int = 10) -> list[dict]:
    """Get most common risk types across all or one entry."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM scan_history WHERE email=? ORDER BY scanned_at DESC LIMIT 1",
        (email,),
    )
    latest = cur.fetchone()
    risks = []
    if latest:
        import json
        try:
            findings = json.loads(latest["findings"])
            for key in ["risks", "all_risks"]:
                if key in findings:
                    risks = findings[key]
        except Exception:
            pass
    conn.close()
    return risks[:limit]


def get_breach_source_breakdown(email: str) -> dict:
    """Breakdown of breach sources for an email."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM scan_history WHERE email=? AND scan_type='full' ORDER BY scanned_at DESC LIMIT 1",
        (email,),
    )
    latest = cur.fetchone()
    breakdown = {}
    if latest:
        import json
        try:
            findings = json.loads(latest["findings"])
            breach = findings.get("breach", {})
            breakdown = {
                "hibp": breach.get("breach_count", 0) if breach else 0,
                "dehashed": len([b for b in breach.get("all_breaches", []) if b.get("source") == "dehashed"]) if breach else 0,
                "leakcheck": len([b for b in breach.get("all_breaches", []) if b.get("source") == "leakcheck"]) if breach else 0,
            }
        except Exception:
            pass
    conn.close()
    return breakdown


def get_data_type_exposure(email: str) -> dict:
    """What types of data are exposed across all breaches for an email."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(
        "SELECT * FROM scan_history WHERE email=? AND scan_type='full' ORDER BY scanned_at DESC LIMIT 1",
        (email,),
    )
    latest = cur.fetchone()
    data_types = {}
    if latest:
        import json
        try:
            findings = json.loads(latest["findings"])
            for dt in findings.get("data_types_exposed", []):
                data_types[dt] = data_types.get(dt, 0) + 1
        except Exception:
            pass
    conn.close()
    return data_types

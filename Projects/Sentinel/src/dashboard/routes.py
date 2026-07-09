"""
Sentinel Dashboard Routes — FastAPI endpoints for the unified security dashboard.
Combines Sentinel SIEM stats + RedFlag threat monitor stats + correlated threats.
"""
import os, sqlite3
from datetime import datetime, timezone, timedelta
from typing import Optional
from fastapi import FastAPI, HTTPException, Query
from pydantic import Field

from src.dashboard.models import (
    SentinelDashboardStats, CorrelatedThreatSummary,
    UnifiedThreatFeed, CVESummary,
)
from src.storage.sqlite_backend import (
    get_dashboard_stats, query_events, list_rules,
    get_alert_counts,
)
from src.unified.correlation import correlate_threats
from src.unified.cve_pipeline import get_top_cves, init_cve_db, get_kev
from src.unified.cross_product import ingest_redflag_alerts

SENTINEL_DB = os.environ.get("SENTINEL_DB", "/tmp/sentinel.db")
REDFLAG_DB = os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db")


def _build_unified_stats() -> SentinelDashboardStats:
    """Build the full unified stats from both products."""
    sentinel_stats = get_dashboard_stats(SENTINEL_DB)

    # Pull RedFlag stats from shared DB
    redflag_monitored = 0
    redflag_unresolved = 0
    redflag_critical = 0
    redflag_high = 0

    try:
        conn = sqlite3.connect(REDFLAG_DB, timeout=5)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT COUNT(*) as cnt FROM monitored_entries WHERE active=1")
        redflag_monitored = cur.fetchone()["cnt"]
        cur.execute("""
            SELECT severity, COUNT(*) as cnt
            FROM alerts WHERE resolved=0 GROUP BY severity
        """)
        for row in cur.fetchall():
            sev = row["severity"].upper()
            count = row["cnt"]
            redflag_unresolved += count
            if sev == "CRITICAL":
                redflag_critical = count
            elif sev == "HIGH":
                redflag_high = count
        conn.close()
    except sqlite3.OperationalError:
        pass  # RedFlag DB not initialized yet

    # Correlated threats count
    threats = correlate_threats(sentinel_db=SENTINEL_DB, redflag_db=REDFLAG_DB, window_hours=24)
    top_score = max((t["threat_score"] for t in threats), default=0)

    # CVE stats
    init_cve_db(SENTINEL_DB)
    recent_cves = get_top_cves(SENTINEL_DB, limit=20, since_days=30)
    kev = get_kev()

    return SentinelDashboardStats(
        events_24h=sentinel_stats.get("events_24h", 0),
        active_sources=sentinel_stats.get("active_sources", 0),
        open_alerts=sentinel_stats.get("open_alerts", 0),
        severity_breakdown=sentinel_stats.get("severity_breakdown", {}),
        top_sources=sentinel_stats.get("top_sources", []),
        redflag_monitored=redflag_monitored,
        redflag_unresolved_alerts=redflag_unresolved,
        redflag_critical=redflag_critical,
        redflag_high=redflag_high,
        correlated_threats=len(threats),
        top_threat_score=top_score,
        recent_cves=len(recent_cves),
        kev_entries=len(kev),
        updated_at=datetime.now(timezone.utc),
    )


def _get_threat_feed(
    hours: int = 24,
    severity: Optional[str] = None,
    limit: int = 50,
) -> UnifiedThreatFeed:
    """Get the unified threat feed combining all sources."""
    # Pull correlated threats
    threats = correlate_threats(sentinel_db=SENTINEL_DB, redflag_db=REDFLAG_DB, window_hours=hours)
    if severity:
        threats = [t for t in threats if t["severity"].upper() == severity.upper()]

    # Pull recent Sentinel alerts
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    sentinel_events = query_events(
        db_path=SENTINEL_DB,
        start_time=cutoff,
        limit=limit,
    )

    # Pull RedFlag alerts
    redflag_alerts = []
    try:
        conn = sqlite3.connect(REDFLAG_DB, timeout=5)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("""
            SELECT a.*, m.email
            FROM alerts a
            JOIN monitored_entries m ON m.id = a.entry_id
            WHERE a.resolved = 0 AND a.created_at >= ?
            ORDER BY a.created_at DESC LIMIT ?
        """, (cutoff.isoformat(), limit))
        for row in cur.fetchall():
            redflag_alerts.append({
                "alert_id": row["id"],
                "source": "redflag",
                "email": row["email"],
                "alert_type": row["alert_type"],
                "severity": row["severity"],
                "message": row["message"],
                "created_at": row["created_at"],
            })
        conn.close()
    except sqlite3.OperationalError:
        pass

    # Pull recent CVEs
    init_cve_db(SENTINEL_DB)
    recent_cves = get_top_cves(SENTINEL_DB, limit=20, since_days=hours // 24 * 30)

    correlated_summaries = [
        CorrelatedThreatSummary(
            correlation_id=t["correlation_id"],
            title=t["title"],
            severity=t["severity"],
            threat_score=t["threat_score"],
            event_count=t["event_count"],
            sources=t["sources"],
            mitre_tactics=t["mitre_tactics"],
            recommended_action=t.get("recommended_action", ""),
            first_seen=datetime.fromisoformat(t["first_seen"]) if t.get("first_seen") else None,
            last_seen=datetime.fromisoformat(t["last_seen"]) if t.get("last_seen") else None,
        )
        for t in threats[:limit]
    ]

    return UnifiedThreatFeed(
        alerts=redflag_alerts,
        correlated_threats=correlated_summaries,
        recent_cves=[dict(c) for c in recent_cves],
        total_count=len(threats) + len(redflag_alerts),
        updated_at=datetime.now(timezone.utc),
    )


def create_dashboard_app() -> FastAPI:
    """Create the dashboard FastAPI app."""
    app = FastAPI(
        title="Sentinel Dashboard API",
        version="0.1.0",
        description="Unified security dashboard — SIEM + threat monitoring + correlation",
    )

    @app.get("/dashboard/stats")
    async def dashboard_stats():
        """Unified stats combining Sentinel SIEM + RedFlag threat monitoring."""
        return _build_unified_stats()

    @app.get("/dashboard/threat-feed")
    async def threat_feed(
        hours: int = Query(default=24, le=168),
        severity: Optional[str] = None,
        limit: int = Query(default=50, le=200),
    ):
        """Combined threat feed: Sentinel events + RedFlag alerts + correlated threats."""
        return _get_threat_feed(hours, severity, limit)

    @app.get("/dashboard/correlations")
    async def correlations(
        hours: int = Query(default=24, le=168),
        min_score: int = Query(default=30, ge=0, le=100),
    ):
        """Get correlated threats with optional minimum score filter."""
        threats = correlate_threats(
            sentinel_db=SENTINEL_DB,
            redflag_db=REDFLAG_DB,
            window_hours=hours,
        )
        filtered = [t for t in threats if t["threat_score"] >= min_score]
        return {
            "correlations": filtered,
            "count": len(filtered),
            "hours": hours,
            "min_score": min_score,
        }

    @app.post("/dashboard/ingest-redflag")
    async def ingest_redflag():
        """Pull RedFlag alerts into Sentinel as OCSF events."""
        result = ingest_redflag_alerts(
            redflag_db=REDFLAG_DB,
            sentinel_db=SENTINEL_DB,
            hours=24,
        )
        return result

    @app.get("/health")
    async def health():
        return {"status": "ok", "service": "sentinel-dashboard"}

    return app

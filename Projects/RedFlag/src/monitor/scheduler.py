#!/usr/bin/env python3
"""
RedFlag Monitoring Scheduler
Schedules periodic re-scans of monitored emails and domains.
Supports cron-based scheduling and ad-hoc scan triggers.
"""
import time, json, os, sqlite3
from datetime import datetime, timezone, timedelta
from typing import Optional
from dataclasses import dataclass, asdict
from threading import Thread
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger

from scanners.dns_scanner import scan as dns_scan, tls_check, email_security
from scanners.breach_aggregator import full_breach_scan, check_hibp, detect_spear_phishing
from scanners.hibp_scanner import hibp_all
from scanners.darkweb_scanner import monitor_email
from logging_config import get_logger
log = get_logger("monitor.scheduler")


DB_PATH = os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db")


@dataclass
class MonitorEntry:
    id: int
    email: str
    domain: str
    scan_interval_hours: int  # default 24
    last_scan: str | None
    threat_score: int
    exposure_level: str  # LOW / MEDIUM / HIGH / CRITICAL
    active: bool
    created_at: str


def init_db():
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.executescript("""
    CREATE TABLE IF NOT EXISTS monitored_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT NOT NULL,
        domain TEXT DEFAULT '',
        scan_interval_hours INTEGER DEFAULT 24,
        last_scan TEXT,
        threat_score INTEGER DEFAULT 0,
        exposure_level TEXT DEFAULT 'LOW',
        active INTEGER DEFAULT 1,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(email)
    );
    CREATE TABLE IF NOT EXISTS scan_history (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT,
        domain TEXT,
        scan_type TEXT,
        threat_score INTEGER,
        findings TEXT,  -- JSON
        scanned_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        entry_id INTEGER,
        alert_type TEXT,
        severity TEXT,
        message TEXT,
        findings INTEGER DEFAULT 0,
        resolved INTEGER DEFAULT 0,
        suppressed INTEGER DEFAULT 0,
        escalated INTEGER DEFAULT 0,
        occurrence_count INTEGER DEFAULT 1,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (entry_id) REFERENCES monitored_entries(id)
    );
    CREATE INDEX IF NOT EXISTS idx_history_email ON scan_history(email);
    CREATE INDEX IF NOT EXISTS idx_alerts_active ON alerts(resolved, created_at);
    """)
    conn.commit()
    conn.close()


def add_entry(email: str, domain: str = "", interval: int = 24) -> dict:
    """Add an email/domain to monitoring."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    try:
        cur.execute("""
            INSERT OR REPLACE INTO monitored_entries (email, domain, scan_interval_hours, last_scan, active)
            VALUES (?, ?, ?, NULL, 1)
        """, (email, domain, interval))
        conn.commit()
        entry_id = cur.lastrowid
        conn.close()
        return {"status": "added", "entry_id": entry_id, "email": email}
    except Exception as e:
        conn.close()
        return {"status": "error", "message": str(e)}


def remove_entry(email: str) -> dict:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("DELETE FROM monitored_entries WHERE email=?", (email,))
    conn.commit()
    affected = cur.rowcount
    conn.close()
    return {"status": "removed" if affected else "not_found", "email": email}


def run_full_scan(email: str, domain: str = "") -> dict:
    """
    Run a full threat scan on an email/domain.
    Returns aggregated results with new alerts triggered.
    """
    results = {"email": email, "domain": domain, "scan_time": datetime.now(timezone.utc).isoformat()}
    alerts = []

    # Breach scan
    breach = full_breach_scan(email)
    results["breach"] = breach

    # Dark web
    darkweb = monitor_email(email, os.environ.get("LEAKCHECK_API_KEY", ""))
    results["darkweb"] = darkweb

    # HIBP full
    if os.environ.get("HIBP_API_KEY"):
        hibp = hibp_all(email)
        results["hibp"] = hibp

    # Domain scan
    if domain:
        dns = dns_scan(domain)
        tls = tls_check(domain)
        results["dns"] = dns
        results["tls"] = tls

    # Calculate overall threat score
    breach_score = min(100, (breach.get("exposure_score", 0) or 0) * 10)
    darkweb_score = darkweb.get("threat_score", 0)
    dns_score = dns.get("threat_score", 0) if domain else 0
    total_score = max(breach_score, darkweb_score, dns_score)
    exposure = "CRITICAL" if total_score >= 70 else "HIGH" if total_score >= 45 else "MEDIUM" if total_score >= 20 else "LOW"

    results["threat_score"] = total_score
    results["exposure_level"] = exposure

    # Generate alerts
    if exposure in ("CRITICAL", "HIGH"):
        alerts.append({
            "type": "high_exposure",
            "severity": exposure,
            "message": f"{email}: {exposure} exposure (score {total_score})",
            "findings": breach.get("breach_count", 0) + darkweb.get("total_hits", 0),
        })

    # Store history
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO scan_history (email, domain, scan_type, threat_score, findings)
        VALUES (?, ?, 'full', ?, ?)
    """, (email, domain, total_score, json.dumps(results)))

    # Update entry
    cur.execute("""
        UPDATE monitored_entries SET last_scan=?, threat_score=?, exposure_level=?
        WHERE email=?
    """, (datetime.now(timezone.utc).isoformat(), total_score, exposure, email))
    conn.commit()
    conn.close()

    results["alerts"] = alerts
    return results


def get_status(email: str = "") -> dict:
    """Get current monitoring status."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    if email:
        cur.execute("SELECT * FROM monitored_entries WHERE email=? AND active=1", (email,))
        row = cur.fetchone()
        if not row:
            conn.close()
            return {"error": "not_found"}
        cur.execute("SELECT * FROM scan_history WHERE email=? ORDER BY scanned_at DESC LIMIT 10", (email,))
        history = [dict(r) for r in cur.fetchall()]
        conn.close()
        entry = dict(row)
        entry["history"] = history
        return entry

    cur.execute("SELECT * FROM monitored_entries WHERE active=1 ORDER BY threat_score DESC")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()

    summary = {"total_monitored": len(rows), "critical": 0, "high": 0, "medium": 0, "low": 0}
    for r in rows:
        summary[r["exposure_level"].lower()] += 1

    return {"entries": rows, "summary": summary}


# ── Breach Delta Tracking ──────────────────────────────────────────────────────
# Track new breaches since last scan — stored in scan_history as JSON.

def get_breach_delta(email: str) -> dict:
    """
    Compare latest scan to previous scan for an email.
    Returns newly detected breaches (new sources, new breach names).
    """
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(
        "SELECT id, scanned_at, findings FROM scan_history "
        "WHERE email=? AND scan_type='full' ORDER BY scanned_at DESC LIMIT 2",
        (email,),
    )
    rows = cur.fetchall()
    conn.close()

    if len(rows) < 2:
        return {"status": "first_scan", "email": email, "new_breaches": []}

    latestFindings = _safe_parseFindings(rows[0]["findings"])
    prevFindings = _safe_parseFindings(rows[1]["findings"])

    latest_breaches = _build_breach_set(latestFindings)
    prev_breaches = _build_breach_set(prevFindings)

    # Delta = what's in latest but NOT in previous
    new_breaches = latest_breaches - prev_breaches

    # Also flag new sources appearing for the first time
    latest_sources = set(latestFindings.get("breach_sources", []))
    prev_sources = set(prevFindings.get("breach_sources", []))
    new_sources = latest_sources - prev_sources

    return {
        "email": email,
        "status": "delta_computed",
        "new_breaches": list(new_breaches),
        "new_sources": list(new_sources),
        "total_new": len(new_breaches),
        "scan_time": datetime.now(timezone.utc).isoformat(),
    }


def _safe_parseFindings(findings_raw: str) -> dict:
    try:
        return json.loads(findings_raw) if isinstance(findings_raw, str) else {}
    except Exception:
        return {}


def _build_breach_set(findings: dict) -> set[tuple]:
    """Convert a scan's breach data into a hashable set of (source, breach_name) tuples."""
    breaches = findings.get("all_breaches", [])
    if not breaches:
        return set()
    return {
        tuple(sorted({
            "source": b.get("source", ""),
            "name": b.get("name", b.get("title", b.get("source", "unknown"))),
        }.items()))
        for b in breaches
        if isinstance(b, dict)
    }


# ── Scheduler Toggle ──────────────────────────────────────────────────────────
def set_scheduler_enabled(enabled: bool) -> dict:
    """Enable or disable the background scheduler."""
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    # Store preference in a meta table
    cur.execute(
        "CREATE TABLE IF NOT EXISTS redflag_meta (key TEXT PRIMARY KEY, value TEXT)"
    )
    cur.execute(
        "INSERT OR REPLACE INTO redflag_meta (key, value) VALUES ('scheduler_enabled', ?)",
        ("1" if enabled else "0",),
    )
    conn.commit()
    conn.close()
    return {"status": "ok", "scheduler_enabled": enabled}


def is_scheduler_enabled() -> bool:
    """Check if scheduler is enabled in settings."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE IF NOT EXISTS redflag_meta (key TEXT PRIMARY KEY, value TEXT)"
    )
    cur.execute(
        "SELECT value FROM redflag_meta WHERE key='scheduler_enabled'",
    )
    row = cur.fetchone()
    conn.close()
    if row is None:
        return True  # Default: ON for all active entries
    return row["value"] == "1"


def start_scheduler() -> BackgroundScheduler:
    """Start background scheduler for periodic scans. ON by default for active entries."""
    init_db()
    scheduler = BackgroundScheduler()

    def _scheduled_scan():
        conn = sqlite3.connect(DB_PATH)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT * FROM monitored_entries WHERE active=1")
        for row in cur.fetchall():
            entry = dict(row)
            last_scan = entry.get("last_scan")
            interval = entry.get("scan_interval_hours", 24)
            if last_scan:
                last = datetime.fromisoformat(last_scan)
                if datetime.now(timezone.utc) - last < timedelta(hours=interval):
                    continue  # not due yet
            log.info(f"[RedFlag Scheduler] Scanning {entry['email']}...")
            result = run_full_scan(entry["email"], entry.get("domain", ""))
            log.info(f"  → Score: {result.get('threat_score')}/100 ({result.get('exposure_level')})")

        conn.close()

    scheduler.add_job(
        _scheduled_scan,
        IntervalTrigger(hours=1),
        id="redflag_sweep",
        replace_existing=True,
    )
    scheduler.start()
    log.info("[RedFlag Scheduler] Started — running every hour")
    return scheduler


if __name__ == "__main__":
    init_db()
    import sys
    if len(sys.argv) > 1:
        cmd = sys.argv[1]
        if cmd == "add":
            email = sys.argv[2] if len(sys.argv) > 2 else input("Email: ")
            domain = sys.argv[3] if len(sys.argv) > 3 else ""
            print(add_entry(email, domain))
        elif cmd == "scan":
            email = sys.argv[2] if len(sys.argv) > 2 else "test@example.com"
            r = run_full_scan(email)
            print(f"Score: {r['threat_score']}/100 ({r['exposure_level']})")
            print(f"Breaches: {r.get('breach', {}).get('total_breaches', 0)}")
            print(f"Dark web hits: {r.get('darkweb', {}).get('total_hits', 0)}")
        elif cmd == "status":
            print(get_status())
        elif cmd == "daemon":
            start_scheduler()
            while True:
                time.sleep(60)
    else:
        print("Usage: python -m monitor.scheduler [add|scan|status|daemon]")

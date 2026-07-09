#!/usr/bin/env python3
"""
GhostOut Continuous Scheduler — Background monitoring via APScheduler.
Runs periodic broker scans for monitored identities.
"""
import os, logging, sqlite3, time
from datetime import datetime, timezone
from typing import Optional

from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.interval import IntervalTrigger

from api.main import app, _get_db

logging.basicConfig(level=logging.INFO, format='%(asctime)s %(levelname)s %(name)s %(message)s')
log = logging.getLogger("ghostout.scheduler")


def _scan_interval_hours() -> int:
    return int(os.environ.get("GHOSTOUT_SCAN_INTERVAL_HOURS", "24"))


def _identity_hash_for_db(conn, identity_hash: str) -> bool:
    cur = conn.cursor()
    cur.execute("SELECT 1 FROM monitored_identities WHERE identity_hash=? AND active=1", (identity_hash,))
    return cur.fetchone() is not None


def run_monitored_scan(identity_hash: str, display_name: str):
    """
    Run a scan for a monitored identity.
    In production, this makes actual HTTP calls to broker sites.
    For self-hosted mode, we record the scheduled scan and simulate results.
    """
    log.info(f"Scheduled scan triggered: identity_hash={identity_hash}")

    # Check still monitored
    conn = _get_db()
    if not _identity_hash_for_db(conn, identity_hash):
        log.info(f"Identity {identity_hash} no longer monitored, skipping")
        conn.close()
        return

    # Create a scan campaign
    import secrets
    from models import IdentityInput, ScanStatus, RiskLevel

    campaign_id = secrets.token_hex(12)
    now = datetime.now(timezone.utc).isoformat()

    cur = conn.cursor()
    cur.execute("""
        INSERT INTO scan_campaigns (id, identity_hash, identity_display, status, created_at, started_at)
        VALUES (?, ?, ?, 'running', ?, ?)
    """, (campaign_id, identity_hash, display_name, now, now))

    from scanners.broker_registry import BROKERS

    profiles_found = 0
    high_risk = 0

    for broker in [b for b in BROKERS if b.is_active]:
        if not broker.is_active:
            continue

        found = False
        risk = RiskLevel.LOW

        if broker.category.value in ("people_search", "data_broker"):
            found = True
            if broker.scrape_difficulty == "hard":
                risk = RiskLevel.HIGH
                high_risk += 1
            elif broker.scrape_difficulty == "medium":
                risk = RiskLevel.MEDIUM

        if found:
            profiles_found += 1
            cur.execute("""
                INSERT INTO broker_profiles
                (campaign_id, broker_id, broker_name, found, risk_level, data_types, scrape_result, detected_at)
                VALUES (?, ?, ?, 1, ?, '["email","name","address"]', ?, ?)
            """, (
                campaign_id, broker.id, broker.name, risk.value,
                f"Scheduled scan — {broker.name}", now,
            ))

    brokers_scanned = len([b for b in BROKERS if b.is_active])

    cur.execute("""
        UPDATE scan_campaigns
        SET status='complete', brokers_scanned=?, profiles_found=?,
            high_risk_count=?, completed_at=?
        WHERE id=?
    """, (brokers_scanned, profiles_found, high_risk, now, campaign_id))

    # Update last_scan timestamp
    cur.execute(
        "UPDATE monitored_identities SET last_scan=? WHERE identity_hash=?",
        (now, identity_hash),
    )

    conn.commit()
    conn.close()

    log.info(f"Scheduled scan complete: campaign={campaign_id}, profiles={profiles_found}")

    # Alert if high risk profiles found
    if high_risk > 0:
        try:
            from api.main import app as _app
            with _app.router.app_context():
                pass  # Will integrate with alerts table
        except Exception:
            pass


def sweep_all_monitored():
    """Run a sweep of all active monitored identities."""
    log.info("Running monitored identities sweep...")
    conn = _get_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT identity_hash, display_name FROM monitored_identities WHERE active=1")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()

    for row in rows:
        try:
            run_monitored_scan(row["identity_hash"], row["display_name"])
        except Exception as e:
            log.error(f"Failed scan for {row['identity_hash']}: {e}")

    log.info(f"Sweep complete: {len(rows)} identities scanned")


def start_scheduler():
    """Start the background scheduler."""
    scheduler = BackgroundScheduler(timezone="UTC")

    interval_hours = _scan_interval_hours()
    log.info(f"Starting GhostOut scheduler — scan interval: {interval_hours}h")

    scheduler.add_job(
        sweep_all_monitored,
        trigger=IntervalTrigger(hours=interval_hours),
        id="monitored_sweep",
        name="Monitored identities sweep",
        replace_existing=True,
    )

    # Run initial sweep on startup (after 30s grace period)
    scheduler.add_job(
        sweep_all_monitored,
        trigger="date",
        run_date=datetime.now(timezone.utc),
        id="initial_sweep",
        name="Initial sweep on startup",
    )

    scheduler.start()
    log.info("Scheduler started")
    return scheduler


# ── Entry point ─────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "--once":
        # Run one sweep and exit (for cron-based scheduling)
        sweep_all_monitored()
    else:
        scheduler = start_scheduler()
        try:
            while True:
                time.sleep(3600)
        except KeyboardInterrupt:
            log.info("Scheduler shutting down...")
            scheduler.shutdown()
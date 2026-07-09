"""
Cross-Product Ingestion — MITHRIL Intelligence Layer
Pulls signals from RedFlag breach/DNS/phishing monitoring into Sentinel.
Uses a shared SQLite DB path via env var, or HTTP API if deployed separately.
"""
import os, json, sqlite3, hashlib
from datetime import datetime, timezone
from typing import Optional
from urllib.request import urlopen, Request
from urllib.error import URLError
import logging

logger = logging.getLogger("sentinel.ingestion")

REDFLAG_DB = os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db")
SENTINEL_DB = os.environ.get("SENTINEL_DB", "/tmp/sentinel.db")
REDFLAG_API_URL = os.environ.get("REDFLAG_API_URL", "")
REDFLAG_API_KEY = os.environ.get("REDFLAG_API_KEY", "")


def _ocsf_uid(prefix: str, value: str) -> str:
    """Generate a stable OCSF UID from prefix + value hash."""
    h = hashlib.sha1(f"{prefix}:{value}".encode()).hexdigest()[:12]
    return f"{prefix.lower()}-{h}"


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ── Alert Source → OCSF Mapping ─────────────────────────────────────────────

REDFLAG_TO_OCSF_CLASS = {
    "breach_found": (4, 6002),   # SECURITY, VULNERABILITY
    "darkweb_hit": (4, 6002),
    "dns_change": (4, 6003),     # SECURITY, INCIDENT
    "phishing_detected": (4, 6001),  # SECURITY_ALERT
    "spear_phishing": (4, 6001),
    "tls_expiring": (4, 6003),
    "port_exposed": (4, 6003),
    "hibp_exposure": (4, 6002),
}

REDFLAG_SEVERITY_TO_OCSF = {
    "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4
}


def _fetch_redflag_alerts(db_path: str, hours: int = 24) -> list[dict]:
    """Load recent RedFlag alerts directly from shared DB."""
    conn = sqlite3.connect(db_path, timeout=5)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cutoff = (datetime.now(timezone.utc).replace(microsecond=0)
              .timestamp() - hours * 3600)
    try:
        cur.execute("""
            SELECT a.*, m.email, m.domain
            FROM alerts a
            JOIN monitored_entries m ON m.id = a.entry_id
            WHERE a.created_at >= ?
            ORDER BY a.created_at DESC
        """, (datetime.fromtimestamp(cutoff, tz=timezone.utc).isoformat(),))
        rows = cur.fetchall()
    except sqlite3.OperationalError:
        rows = []
    conn.close()
    return [dict(r) for r in rows]


def ingest_redflag_alerts(
    redflag_db: str = REDFLAG_DB,
    sentinel_db: str = SENTINEL_DB,
    hours: int = 24,
) -> dict:
    """
    Pull recent RedFlag alerts and store as OCSF events in Sentinel DB.
    Returns counts of ingested signals.
    """
    alerts = _fetch_redflag_alerts(redflag_db, hours)
    if not alerts:
        return {"checked": 0, "ingested": 0, "skipped": 0}

    # Connect to Sentinel DB and insert OCSF events
    from src.storage.sqlite_backend import init_db
    init_db(sentinel_db)

    conn = sqlite3.connect(sentinel_db, timeout=10)
    cur = conn.cursor()
    ingested = 0
    skipped = 0

    for alert in alerts:
        alert_type = alert.get("alert_type", "")
        class_pair = REDFLAG_TO_OCSF_CLASS.get(alert_type, (4, 6001))
        category_uid, class_uid = class_pair

        severity = alert.get("severity", "MEDIUM")
        severity_id = REDFLAG_SEVERITY_TO_OCSF.get(severity.upper(), 1)

        uid = _ocsf_uid("rf", alert.get("message", str(alert.get("id", "x"))))

        try:
            cur.execute("""
                INSERT OR IGNORE INTO events (
                    uid, record_index, time, category_uid, class_uid,
                    severity_id, source, source_name, source_type,
                    source_module, event_type, status, severity,
                    actor_json, raw_data, raw_tags_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                uid,
                0,
                _now().isoformat(),
                category_uid,
                class_uid,
                severity_id,
                "redflag",
                alert.get("email", "unknown@redflag"),
                "custom",
                "unified_ingestion",
                alert_type,
                "unknown",
                severity.lower(),
                json.dumps({"email": alert.get("email"), "domain": alert.get("domain", ""), "entry_id": alert.get("entry_id", 0)}),
                json.dumps({
                    "redflag_alert_id": alert.get("id"),
                    "alert_type": alert_type,
                    "findings": alert.get("findings", 0),
                }),
                "[]",
            ))
            if cur.rowcount:
                ingested += 1
            else:
                skipped += 1
        except sqlite3.IntegrityError:
            skipped += 1

    conn.commit()
    conn.close()

    logger.info(f"[Ingestion] RedFlag alerts: {ingested} ingested, {skipped} skipped (of {len(alerts)})")
    return {"checked": len(alerts), "ingested": ingested, "skipped": skipped}


# ── HTTP API ingestion (separate deployment) ────────────────────────────────

def _http_get(path: str) -> Optional[dict]:
    """Make authenticated GET to RedFlag API."""
    if not REDFLAG_API_URL or not REDFLAG_API_KEY:
        return None
    url = f"{REDFLAG_API_URL.rstrip('/')}{path}"
    req = Request(url, headers={"X-API-Key": REDFLAG_API_KEY})
    try:
        with urlopen(req, timeout=10) as resp:
            return json.loads(resp.read())
    except URLError as e:
        logger.warning(f"[Ingestion] RedFlag API unreachable: {e}")
        return None


def ingest_redflag_via_api(
    alert_types: list[str] = ["breach_found", "darkweb_hit", "phishing_detected"],
    limit: int = 100,
) -> dict:
    """
    Fetch alerts from RedFlag HTTP API and store as OCSF events.
    Falls back to DB ingestion if API is not configured.
    """
    if not REDFLAG_API_URL:
        return ingest_redflag_alerts()

    from src.storage.sqlite_backend import init_db
    init_db(SENTINEL_DB)

    results = {"ingested": 0, "skipped": 0}
    conn = sqlite3.connect(SENTINEL_DB, timeout=10)
    cur = conn.cursor()

    for alert_type in alert_types:
        data = _http_get(f"/alerts?alert_type={alert_type}&limit={limit}")
        if not data or "alerts" not in data:
            continue

        for alert in data["alerts"]:
            uid = _ocsf_uid("rf", f"{alert_type}:{alert.get('id', 'x')}")
            class_pair = REDFLAG_TO_OCSF_CLASS.get(alert_type, (4, 6001))
            category_uid, class_uid = class_pair
            severity = alert.get("severity", "MEDIUM")
            severity_id = REDFLAG_SEVERITY_TO_OCSF.get(severity.upper(), 1)

            try:
                cur.execute("""
                    INSERT OR IGNORE INTO events (
                        uid, record_index, time, category_uid, class_uid,
                        severity_id, source, source_type, source_module,
                        event_type, status, severity, raw_tags_json
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """, (
                    uid, 0, _now().isoformat(), category_uid, class_uid,
                    severity_id, "redflag", "custom", "unified_ingestion",
                    alert_type, "unknown", severity.lower(), "[]",
                ))
                if cur.rowcount:
                    results["ingested"] += 1
                else:
                    results["skipped"] += 1
            except sqlite3.IntegrityError:
                results["skipped"] += 1

    conn.commit()
    conn.close()
    return results

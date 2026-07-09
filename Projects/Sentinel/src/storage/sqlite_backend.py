#!/usr/bin/env python3
"""
Sentinel Storage — SQLite Backend
Stores OCSF-normalized events, rules, alerts, and source metadata.
Supports both SQLite (small org) and TimescaleDB (scaling).
"""
import os, sqlite3, json
from datetime import datetime, timezone, timedelta
from typing import Optional, Generator
from contextlib import contextmanager

from shared.models import OCSFEvent, LogSource, DetectionRule, Alert, AlertStatus, AlertTimelineEntry


DB_PATH = os.environ.get("SENTINEL_DB", "/tmp/sentinel.db")


# ── Schema Init ────────────────────────────────────────────────────────────────

def init_db(db_path: str = DB_PATH):
    """Initialize Sentinel SQLite schema."""
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.executescript("""
    CREATE TABLE IF NOT EXISTS events (
        uid TEXT NOT NULL,
        record_index INTEGER NOT NULL,
        time TEXT NOT NULL,
        category_uid INTEGER NOT NULL,
        class_uid INTEGER NOT NULL,
        severity_id INTEGER NOT NULL,
        source TEXT NOT NULL,
        source_name TEXT,
        source_type TEXT NOT NULL,
        source_module TEXT NOT NULL,
        event_type TEXT NOT NULL,
        status TEXT DEFAULT 'unknown',
        status_code TEXT,
        severity TEXT NOT NULL,
        actor_json TEXT,
        object_json TEXT,
        src_endpoint_json TEXT,
        dst_endpoint_json TEXT,
        connection_uid TEXT,
        direction TEXT,
        email_json TEXT,
        raw_data TEXT,
        raw_tags_json TEXT,
        product TEXT DEFAULT 'Sentinel',
        product_version TEXT DEFAULT '0.1.0',
        profile TEXT DEFAULT 'MITHRIL-Sentinel',
        ingested_at TEXT DEFAULT CURRENT_TIMESTAMP,
        PRIMARY KEY (uid, record_index)
    );

    CREATE INDEX IF NOT EXISTS idx_events_time ON events(time DESC);
    CREATE INDEX IF NOT EXISTS idx_events_source ON events(source);
    CREATE INDEX IF NOT EXISTS idx_events_class_uid ON events(class_uid);
    CREATE INDEX IF NOT EXISTS idx_events_severity ON events(severity_id);
    CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(actor_json);

    CREATE TABLE IF NOT EXISTS detection_rules (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT NOT NULL,
        severity TEXT NOT NULL,
        tags_json TEXT DEFAULT '[]',
        status TEXT DEFAULT 'test',
        sigma_rule TEXT DEFAULT '',
        mitre_tactics_json TEXT DEFAULT '[]',
        mitre_techniques_json TEXT DEFAULT '[]',
        created_at TEXT,
        updated_at TEXT
    );

    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rule_id TEXT NOT NULL,
        rule_name TEXT NOT NULL,
        severity TEXT NOT NULL,
        message TEXT NOT NULL,
        status TEXT DEFAULT 'open',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        first_event_time TEXT,
        last_event_time TEXT,
        event_count INTEGER DEFAULT 0,
        source_count INTEGER DEFAULT 0,
        actor_count INTEGER DEFAULT 0,
        tags_json TEXT DEFAULT '[]',
        mitre_tactics_json TEXT DEFAULT '[]',
        event_uids_json TEXT DEFAULT '[]',
        FOREIGN KEY (rule_id) REFERENCES detection_rules(id)
    );

    CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts(status, created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);

    CREATE TABLE IF NOT EXISTS log_sources (
        name TEXT PRIMARY KEY,
        type TEXT NOT NULL,
        host TEXT NOT NULL,
        status TEXT DEFAULT 'active',
        last_seen TEXT,
        events_received INTEGER DEFAULT 0,
        labels_json TEXT DEFAULT '{}'
    );

    CREATE TABLE IF NOT EXISTS correlation_rules (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        description TEXT,
        window_seconds INTEGER DEFAULT 300,
        threshold_count INTEGER DEFAULT 3,
        conditions_json TEXT DEFAULT '[]',
        enabled INTEGER DEFAULT 1,
        severity TEXT DEFAULT 'medium',
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    """)
    conn.commit()
    conn.close()
    return db_path


@contextmanager
def get_conn(db_path: str = DB_PATH):
    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    yield conn
    conn.close()


# ── Event Ingest ────────────────────────────────────────────────────────────────

def ingest_event(event: OCSFEvent, db_path: str = DB_PATH) -> bool:
    """Store a single normalized OCSF event."""
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    try:
        cur.execute("""
            INSERT INTO events (
                uid, record_index, time, category_uid, class_uid, severity_id,
                source, source_name, source_type, source_module,
                event_type, status, status_code, severity,
                actor_json, object_json, src_endpoint_json, dst_endpoint_json,
                connection_uid, direction, email_json, raw_data, raw_tags_json,
                product, product_version, profile
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (
            event.uid, event.record_index, event.time.isoformat(),
            event.category_uid, event.class_uid, event.severity_id,
            event.source, event.source_name, event.source_type, event.source_module,
            event.event_type, event.status, event.status_code, event.severity,
            event.actor.model_dump_json() if event.actor else None,
            event.object.model_dump_json() if event.object else None,
            event.src_endpoint.model_dump_json() if event.src_endpoint else None,
            event.dst_endpoint.model_dump_json() if event.dst_endpoint else None,
            event.connection_uid, event.direction,
            json.dumps(event.email) if event.email else None,
            event.raw_data, json.dumps(event.raw_tags),
            event.product, event.product_version, event.profile,
        ))
        conn.commit()
        return True
    except sqlite3.IntegrityError:
        return False  # duplicate
    finally:
        conn.close()


def ingest_batch(events: list[OCSFEvent], db_path: str = DB_PATH) -> int:
    """Store a batch of normalized events."""
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    count = 0
    for ev in events:
        try:
            cur.execute("""
                INSERT INTO events (
                    uid, record_index, time, category_uid, class_uid, severity_id,
                    source, source_name, source_type, source_module,
                    event_type, status, status_code, severity,
                    actor_json, object_json, src_endpoint_json, dst_endpoint_json,
                    connection_uid, direction, email_json, raw_data, raw_tags_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                ev.uid, ev.record_index, ev.time.isoformat(),
                ev.category_uid, ev.class_uid, ev.severity_id,
                ev.source, ev.source_name, ev.source_type, ev.source_module,
                ev.event_type, ev.status, ev.status_code, ev.severity,
                ev.actor.model_dump_json() if ev.actor else None,
                ev.object.model_dump_json() if ev.object else None,
                ev.src_endpoint.model_dump_json() if ev.src_endpoint else None,
                ev.dst_endpoint.model_dump_json() if ev.dst_endpoint else None,
                ev.connection_uid, ev.direction,
                json.dumps(ev.email) if ev.email else None,
                ev.raw_data, json.dumps(ev.raw_tags),
            ))
            count += 1
        except sqlite3.IntegrityError:
            pass
    conn.commit()
    conn.close()
    return count


# ── Event Query ────────────────────────────────────────────────────────────────

def query_events(
    db_path: str = DB_PATH,
    source: Optional[str] = None,
    class_uid: Optional[int] = None,
    severity: Optional[str] = None,
    start_time: Optional[datetime] = None,
    end_time: Optional[datetime] = None,
    actor_ip: Optional[str] = None,
    limit: int = 100,
    offset: int = 0,
) -> list[dict]:
    """Query events with optional filters."""
    with get_conn(db_path) as conn:
        cur = conn.cursor()
        q = "SELECT * FROM events WHERE 1=1"
        params = []
        if source:
            q += " AND source = ?"
            params.append(source)
        if class_uid:
            q += " AND class_uid = ?"
            params.append(class_uid)
        if severity:
            q += " AND severity = ?"
            params.append(severity)
        if start_time:
            q += " AND time >= ?"
            params.append(start_time.isoformat())
        if end_time:
            q += " AND time <= ?"
            params.append(end_time.isoformat())
        q += " ORDER BY time DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        cur.execute(q, params)
        return [dict(r) for r in cur.fetchall()]


def search_events(
    query: str,
    db_path: str = DB_PATH,
    limit: int = 100,
) -> list[dict]:
    """Full-text search over raw_data field."""
    with get_conn(db_path) as conn:
        cur = conn.cursor()
        cur.execute(
            "SELECT * FROM events WHERE raw_data LIKE ? ORDER BY time DESC LIMIT ?",
            (f"%{query}%", limit),
        )
        return [dict(r) for r in cur.fetchall()]


# ── Rules ────────────────────────────────────────────────────────────────────────

def upsert_rule(rule: DetectionRule, db_path: str = DB_PATH):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("""
        INSERT OR REPLACE INTO detection_rules
        (id, name, description, severity, tags_json, status, sigma_rule,
         mitre_tactics_json, mitre_techniques_json, created_at, updated_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        rule.id, rule.name, rule.description, rule.severity,
        json.dumps(rule.tags), rule.status, rule.sigma_rule,
        json.dumps(rule.mitre_tactics), json.dumps(rule.mitre_techniques),
        (rule.created_at or datetime.now(timezone.utc)).isoformat(),
        datetime.now(timezone.utc).isoformat(),
    ))
    conn.commit()
    conn.close()


def get_rule(rule_id: str, db_path: str = DB_PATH) -> Optional[dict]:
    with get_conn(db_path) as conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM detection_rules WHERE id = ?", (rule_id,))
        return dict(cur.fetchone()) if cur.fetchone() else None


def list_rules(status: Optional[str] = None, db_path: str = DB_PATH) -> list[dict]:
    with get_conn(db_path) as conn:
        cur = conn.cursor()
        if status:
            cur.execute("SELECT * FROM detection_rules WHERE status = ?", (status,))
        else:
            cur.execute("SELECT * FROM detection_rules")
        return [dict(r) for r in cur.fetchall()]


# ── Alerts ─────────────────────────────────────────────────────────────────────

def create_alert(rule_id: str, rule_name: str, severity: str, message: str,
                 first_event_time: datetime, last_event_time: datetime,
                 event_count: int, event_uids: list[str],
                 tags: list[str] = (), mitre_tactics: list[str] = (),
                 db_path: str = DB_PATH) -> int:
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    # Deduplicate: don't create duplicate alert for same rule within 1 hour
    cur.execute("""
        SELECT id FROM alerts WHERE rule_id = ? AND status != 'resolved'
        AND created_at > datetime('now', '-1 hour')
    """, (rule_id,))
    existing = cur.fetchone()
    if existing:
        conn.close()
        return existing[0]

    cur.execute("""
        INSERT INTO alerts (rule_id, rule_name, severity, message, first_event_time,
                          last_event_time, event_count, event_uids_json,
                          tags_json, mitre_tactics_json)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        rule_id, rule_name, severity, message,
        first_event_time.isoformat(), last_event_time.isoformat(),
        event_count, json.dumps(event_uids),
        json.dumps(list(tags)), json.dumps(list(mitre_tactics)),
    ))
    alert_id = cur.lastrowid
    conn.commit()
    conn.close()
    return alert_id


def get_alerts(
    db_path: str = DB_PATH,
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
) -> list[dict]:
    with get_conn(db_path) as conn:
        cur = conn.cursor()
        q = "SELECT * FROM alerts WHERE 1=1"
        params = []
        if status:
            q += " AND status = ?"
            params.append(status)
        if severity:
            q += " AND severity = ?"
            params.append(severity)
        q += " ORDER BY created_at DESC LIMIT ? OFFSET ?"
        params.extend([limit, offset])
        cur.execute(q, params)
        return [dict(r) for r in cur.fetchall()]


def update_alert_status(alert_id: int, status: AlertStatus, db_path: str = DB_PATH):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("UPDATE alerts SET status = ? WHERE id = ?", (status.value, alert_id))
    conn.commit()
    conn.close()


def get_alert_counts(db_path: str = DB_PATH) -> dict:
    with get_conn(db_path) as conn:
        cur = conn.cursor()
        cur.execute("SELECT status, COUNT(*) as count FROM alerts GROUP BY status")
        counts = {r["status"]: r["count"] for r in cur.fetchall()}
        total = sum(counts.values())
        cur.execute("SELECT severity, COUNT(*) as count FROM alerts GROUP BY severity")
        by_severity = {r["severity"]: r["count"] for r in cur.fetchall()}
        return {**counts, "total": total, "by_severity": by_severity}


# ── Log Sources ───────────────────────────────────────────────────────────────

def upsert_source(source: LogSource, db_path: str = DB_PATH):
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("""
        INSERT OR REPLACE INTO log_sources (name, type, host, status, last_seen, events_received, labels_json)
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        source.name, source.type.value, source.host, source.status,
        source.last_seen.isoformat() if source.last_seen else None,
        source.events_received, json.dumps(source.labels),
    ))
    conn.commit()
    conn.close()


def list_sources(db_path: str = DB_PATH) -> list[dict]:
    with get_conn(db_path) as conn:
        cur = conn.cursor()
        cur.execute("SELECT * FROM log_sources ORDER BY last_seen DESC")
        return [dict(r) for r in cur.fetchall()]


# ── Stats ──────────────────────────────────────────────────────────────────────

def get_dashboard_stats(db_path: str = DB_PATH) -> dict:
    """Top-level stats for dashboard summary."""
    with get_conn(db_path) as conn:
        cur = conn.cursor()
        # Event count last 24h
        cur.execute("""
            SELECT COUNT(*) as count FROM events
            WHERE time > datetime('now', '-24 hours')
        """)
        events_24h = cur.fetchone()["count"]

        # Source count
        cur.execute("SELECT COUNT(*) as count FROM log_sources WHERE status = 'active'")
        active_sources = cur.fetchone()["count"]

        # Alert counts
        cur.execute("SELECT status, COUNT(*) as count FROM alerts GROUP BY status")
        alert_counts = {r["status"]: r["count"] for r in cur.fetchall()}
        cur.execute("SELECT severity, COUNT(*) as count FROM alerts GROUP BY severity")
        by_sev = {r["severity"]: r["count"] for r in cur.fetchall()}
        open_alerts = alert_counts.get("open", 0) + alert_counts.get("acknowledged", 0)

        # Severity breakdown last 24h
        cur.execute("""
            SELECT severity, COUNT(*) as count FROM events
            WHERE time > datetime('now', '-24 hours')
            GROUP BY severity ORDER BY count DESC
        """)
        severity_breakdown = {r["severity"]: r["count"] for r in cur.fetchall()}

        # Top sources by event volume
        cur.execute("""
            SELECT source, source_type, COUNT(*) as count FROM events
            WHERE time > datetime('now', '-24 hours')
            GROUP BY source ORDER BY count DESC LIMIT 10
        """)
        top_sources = [dict(r) for r in cur.fetchall()]

        return {
            "events_24h": events_24h,
            "active_sources": active_sources,
            "open_alerts": open_alerts,
            "alert_counts": alert_counts,
            "by_severity": by_sev,
            "severity_breakdown": severity_breakdown,
            "top_sources": top_sources,
        }


if __name__ == "__main__":
    path = init_db()
    print(f"[Sentinel] DB initialized at {path}")

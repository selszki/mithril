#!/usr/bin/env python3
"""Warden Data Layer — SQLite persistence for alerts, connections, and event history."""
import sqlite3, json, os
from pathlib import Path
from datetime import datetime, timezone, timedelta
from typing import Optional
from contextlib import contextmanager


class WardenDB:
    """SQLite-backed data layer for Warden alerts and event history."""

    SCHEMA = """
    CREATE TABLE IF NOT EXISTS alerts (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rule_id TEXT NOT NULL,
        rule_name TEXT NOT NULL,
        severity TEXT NOT NULL,
        category TEXT NOT NULL,
        message TEXT NOT NULL,
        src_ip TEXT NOT NULL,
        dst_ip TEXT NOT NULL,
        dst_port INTEGER,
        timestamp TEXT NOT NULL,
        mitre_tactics TEXT,       -- JSON array as text
        mitre_techniques TEXT,   -- JSON array as text
        event_count INTEGER DEFAULT 1,
        status TEXT DEFAULT 'open',
        resolved_at TEXT,
        resolved_by TEXT,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS connections (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        src_ip TEXT NOT NULL,
        dst_ip TEXT NOT NULL,
        dst_port INTEGER NOT NULL,
        total_connections INTEGER DEFAULT 1,
        unique_pids INTEGER DEFAULT 1,
        bytes_sent INTEGER DEFAULT 0,
        bytes_recv INTEGER DEFAULT 0,
        first_seen TEXT NOT NULL,
        last_seen TEXT NOT NULL,
        protocols TEXT,           -- JSON array as text
        pids TEXT,                -- JSON array as text
        is_internal INTEGER DEFAULT 0,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL,
        direction TEXT NOT NULL,
        protocol TEXT NOT NULL,
        src_ip TEXT NOT NULL,
        src_port INTEGER,
        dst_ip TEXT NOT NULL,
        dst_port INTEGER,
        status TEXT NOT NULL,
        pid INTEGER,
        comm TEXT,
        size_bytes INTEGER,
        dns_query TEXT,
        ttl INTEGER,
        mac_src TEXT,
        mac_dst TEXT,
        collector TEXT NOT NULL DEFAULT 'bpf'
    );

    CREATE TABLE IF NOT EXISTS rule_stats (
        rule_id TEXT PRIMARY KEY,
        trigger_count INTEGER DEFAULT 0,
        last_triggered TEXT,
        false_positive_count INTEGER DEFAULT 0,
        last_fp_reported TEXT,
        updated_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);
    CREATE INDEX IF NOT EXISTS idx_alerts_rule_id ON alerts(rule_id);
    CREATE INDEX IF NOT EXISTS idx_connections_src_ip ON connections(src_ip);
    CREATE INDEX IF NOT EXISTS idx_connections_dst ON connections(dst_ip, dst_port);
    CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);
    CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);
    """

    def __init__(self, db_path: str = "/var/lib/warden/warden.db"):
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    @contextmanager
    def _conn(self):
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        yield conn
        conn.close()

    def _init_db(self):
        with self._conn() as conn:
            conn.executescript(self.SCHEMA)
            conn.commit()

    # ── Alerts ──────────────────────────────────────────────────────────────

    def insert_alert(self, alert: dict) -> int:
        with self._conn() as conn:
            cursor = conn.execute("""
                INSERT INTO alerts (rule_id, rule_name, severity, category, message,
                    src_ip, dst_ip, dst_port, timestamp, mitre_tactics, mitre_techniques,
                    event_count, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                alert["rule_id"], alert["rule_name"], alert["severity"], alert["category"],
                alert["message"], alert["src_ip"], alert["dst_ip"], alert.get("dst_port"),
                alert["timestamp"], json.dumps(alert.get("mitre_tactics", [])),
                json.dumps(alert.get("mitre_techniques", [])),
                alert.get("event_count", 1),
                datetime.now(timezone.utc).isoformat(),
            ))
            conn.commit()
            return cursor.lastrowid

    def list_alerts(self, severity: Optional[str] = None, status: str = "open",
                    since_days: int = 90, limit: int = 100) -> list[dict]:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=since_days)).isoformat()
        query = "SELECT * FROM alerts WHERE timestamp >= ? AND status = ?"
        params: list = [cutoff, status]
        if severity:
            query += " AND severity = ?"
            params.append(severity)
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        with self._conn() as conn:
            rows = conn.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    def resolve_alert(self, alert_id: int, resolved_by: str = "system") -> bool:
        with self._conn() as conn:
            cursor = conn.execute("""
                UPDATE alerts SET status='resolved', resolved_at=?, resolved_by=?
                WHERE id=?
            """, (datetime.now(timezone.utc).isoformat(), resolved_by, alert_id))
            conn.commit()
            return cursor.rowcount > 0

    def alert_stats(self) -> dict:
        with self._conn() as conn:
            total = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            by_severity = dict(conn.execute(
                "SELECT severity, COUNT(*) FROM alerts GROUP BY severity").fetchall())
            by_rule = dict(conn.execute(
                "SELECT rule_id, COUNT(*) FROM alerts GROUP BY rule_id").fetchall())
            open_count = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE status='open'").fetchone()[0]
        return {"total": total, "open": open_count,
                "by_severity": by_severity, "by_rule": by_rule}

    # ── Connections ──────────────────────────────────────────────────────────

    def upsert_connection(self, conn: dict) -> None:
        now = datetime.now(timezone.utc).isoformat()
        first = conn.get("first_seen", now)
        with self._conn() as conn_db:
            conn_db.execute("""
                INSERT INTO connections (src_ip, dst_ip, dst_port, total_connections,
                    unique_pids, bytes_sent, bytes_recv, first_seen, last_seen,
                    protocols, pids, is_internal, created_at, updated_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(src_ip, dst_ip, dst_port) DO UPDATE SET
                    total_connections=total_connections+1,
                    last_seen=excluded.last_seen,
                    bytes_sent=bytes_sent+excluded.bytes_sent,
                    bytes_recv=bytes_recv+excluded.bytes_recv,
                    updated_at=excluded.updated_at
            """, (
                conn["src_ip"], conn["dst_ip"], conn["dst_port"],
                conn.get("total_connections", 1),
                conn.get("unique_pids", 1),
                conn.get("bytes_sent", 0), conn.get("bytes_recv", 0),
                first, now,
                json.dumps(conn.get("protocols", [])),
                json.dumps(conn.get("pids", [])),
                1 if conn.get("is_internal") else 0,
                now, now,
            ))
            conn_db.commit()

    # ── Events ──────────────────────────────────────────────────────────────

    def insert_events_batch(self, events: list[dict]) -> int:
        if not events:
            return 0
        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as conn_db:
            conn_db.executemany("""
                INSERT INTO events (timestamp, direction, protocol, src_ip, src_port,
                    dst_ip, dst_port, status, pid, comm, size_bytes, dns_query, ttl,
                    mac_src, mac_dst, collector)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, [
                (e.get("timestamp", now), e.get("direction", ""), e.get("protocol", ""),
                 e.get("src_ip", ""), e.get("src_port", 0), e.get("dst_ip", ""),
                 e.get("dst_port", 0), e.get("status", ""), e.get("pid"),
                 e.get("comm"), e.get("size_bytes", 0) or None, e.get("dns_query"),
                 e.get("ttl"), e.get("mac_src"), e.get("mac_dst"),
                 e.get("collector", "unknown"))
                for e in events
            ])
            conn_db.commit()
            return len(events)

    def query_events(self, src_ip: Optional[str] = None, dst_ip: Optional[str] = None,
                     since_hours: int = 24, limit: int = 1000) -> list[dict]:
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=since_hours)).isoformat()
        query = "SELECT * FROM events WHERE timestamp >= ?"
        params: list = [cutoff]
        if src_ip:
            query += " AND src_ip = ?"
            params.append(src_ip)
        if dst_ip:
            query += " AND dst_ip = ?"
            params.append(dst_ip)
        query += " ORDER BY timestamp DESC LIMIT ?"
        params.append(limit)
        with self._conn() as conn_db:
            rows = conn_db.execute(query, params).fetchall()
        return [dict(r) for r in rows]

    # ── Rule Statistics ─────────────────────────────────────────────────────

    def bump_rule_stat(self, rule_id: str) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self._conn() as conn_db:
            conn_db.execute("""
                INSERT INTO rule_stats (rule_id, trigger_count, last_triggered, updated_at)
                VALUES (?, 1, ?, ?)
                ON CONFLICT(rule_id) DO UPDATE SET
                    trigger_count=trigger_count+1,
                    last_triggered=excluded.last_triggered,
                    updated_at=excluded.updated_at
            """, (rule_id, now, now))
            conn_db.commit()

    def get_rule_stats(self) -> dict:
        with self._conn() as conn_db:
            rows = conn_db.execute(
                "SELECT * FROM rule_stats ORDER BY trigger_count DESC").fetchall()
        return [dict(r) for r in rows]

    # ── Maintenance ─────────────────────────────────────────────────────────

    def purge_old_events(self, retention_days: int = 7) -> int:
        cutoff = (datetime.now(timezone.utc) - timedelta(days=retention_days)).isoformat()
        with self._conn() as conn_db:
            cursor = conn_db.execute(
                "DELETE FROM events WHERE timestamp < ?", (cutoff,))
            conn_db.commit()
            return cursor.rowcount

    def vacuum(self) -> None:
        with self._conn() as conn_db:
            conn_db.execute("VACUUM")

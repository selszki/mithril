#!/usr/bin/env python3
"""
GhostOut Test Fixtures
"""
import os
import pytest


@pytest.fixture
def ghostout_db(tmp_path):
    """Create a fresh test DB for tests that need it."""
    db = tmp_path / "ghostout.db"
    os.environ["GHOSTOUT_DB"] = str(db)
    os.environ["GHOSTOUT_SCHEDULER_ENABLED"] = "false"

    import sqlite3
    conn = sqlite3.connect(str(db))
    cur = conn.cursor()
    cur.executescript("""
        CREATE TABLE api_keys (
            id TEXT PRIMARY KEY,
            key_hash TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_used_at TEXT,
            is_active INTEGER DEFAULT 1
        );
        CREATE TABLE scan_campaigns (
            id TEXT PRIMARY KEY,
            identity_hash TEXT NOT NULL,
            identity_display TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            brokers_scanned INTEGER DEFAULT 0,
            profiles_found INTEGER DEFAULT 0,
            high_risk_count INTEGER DEFAULT 0,
            started_at TEXT,
            completed_at TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE broker_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            campaign_id TEXT NOT NULL,
            broker_id TEXT NOT NULL,
            broker_name TEXT NOT NULL,
            found INTEGER DEFAULT 0,
            risk_level TEXT DEFAULT 'low',
            data_types TEXT DEFAULT '[]',
            scrape_result TEXT DEFAULT '',
            verified INTEGER DEFAULT 0,
            detected_at TEXT NOT NULL
        );
        CREATE TABLE removal_campaigns (
            id TEXT PRIMARY KEY,
            identity_hash TEXT NOT NULL,
            identity_display TEXT NOT NULL,
            created_at TEXT NOT NULL,
            completed_count INTEGER DEFAULT 0,
            pending_count INTEGER DEFAULT 0,
            denied_count INTEGER DEFAULT 0,
            total_count INTEGER DEFAULT 0,
            status_breakdown TEXT DEFAULT '{}'
        );
        CREATE TABLE removal_requests (
            id TEXT PRIMARY KEY,
            campaign_id TEXT NOT NULL,
            broker_id TEXT NOT NULL,
            broker_name TEXT NOT NULL,
            identity_hash TEXT NOT NULL,
            framework TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            request_url TEXT,
            request_email TEXT,
            submitted_at TEXT,
            acknowledged_at TEXT,
            completed_at TEXT,
            denied_reason TEXT DEFAULT '',
            follow_ups TEXT DEFAULT '[]',
            notes TEXT DEFAULT '',
            created_at TEXT NOT NULL
        );
        CREATE TABLE monitored_identities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identity_hash TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            scan_interval_hours INTEGER DEFAULT 24,
            last_scan TEXT,
            active INTEGER DEFAULT 1,
            created_at TEXT NOT NULL
        );
        CREATE TABLE alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            campaign_id TEXT,
            entry_id INTEGER DEFAULT 0,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            message TEXT NOT NULL,
            resolved INTEGER DEFAULT 0,
            created_at TEXT NOT NULL
        );
    """)
    conn.commit()
    conn.close()
    yield str(db)


@pytest.fixture
def api_key(ghostout_db):
    """
    Insert a test API key into the DB and reload app state.
    Returns (key_id, key_secret, full_key).
    """
    import bcrypt, secrets
    from datetime import datetime, timezone
    import sqlite3

    key_id = secrets.token_hex(8)
    key_secret = secrets.token_hex(16)
    key_hash = bcrypt.hashpw(key_secret.encode(), bcrypt.gensalt(rounds=12)).decode("ascii")

    conn = sqlite3.connect(ghostout_db)
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO api_keys (id, key_hash, name, created_at) VALUES (?, ?, ?, ?)",
        (key_id, key_hash, "Test Key", datetime.now(timezone.utc).isoformat()),
    )
    conn.commit()
    conn.close()

    # Reload keys into app memory so auth works in TestClient
    from api.main import _load_api_keys
    _load_api_keys()

    return key_id, key_secret, f"{key_id}-{key_secret}"
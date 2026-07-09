-- Warden DB migrations
-- Version 001: initial schema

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
    mitre_tactics TEXT,
    mitre_techniques TEXT,
    event_count INTEGER DEFAULT 1,
    status TEXT DEFAULT 'open',
    resolved_at TEXT,
    resolved_by TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_timestamp ON alerts(timestamp DESC);
CREATE INDEX IF NOT EXISTS idx_alerts_severity ON alerts(severity);

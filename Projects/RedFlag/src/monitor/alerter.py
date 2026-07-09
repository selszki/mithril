#!/usr/bin/env python3
"""
RedFlag Alerter — Alert Deduplication + Escalation Logic
Prevents alert fatigue via deduplication and escalation suppression.
"""
import os, json, sqlite3, hashlib
from datetime import datetime, timezone, timedelta
from typing import Optional
from dataclasses import dataclass, asdict
from enum import Enum

from models import AlertType, AlertSeverity
from logging_config import get_logger
log = get_logger("monitor.alerter")


def _db_path() -> str:
    return os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db")


def _ensure_db() -> None:
    """Create all RedFlag tables if they don't exist."""
    conn = sqlite3.connect(_db_path())
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            entry_id INTEGER NOT NULL,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            message TEXT NOT NULL,
            findings INTEGER DEFAULT 0,
            resolved INTEGER DEFAULT 0,
            suppressed INTEGER DEFAULT 0,
            escalated INTEGER DEFAULT 0,
            occurrence_count INTEGER DEFAULT 1,
            fingerprint TEXT UNIQUE,
            created_at TEXT NOT NULL,
            first_seen TEXT,
            last_seen TEXT
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS monitored_entries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL UNIQUE,
            domain TEXT DEFAULT "",
            scan_interval_hours INTEGER DEFAULT 24,
            threat_score INTEGER DEFAULT 0,
            exposure_level TEXT DEFAULT 'LOW',
            last_scan TEXT,
            active INTEGER DEFAULT 1,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            email TEXT NOT NULL,
            domain TEXT DEFAULT "",
            scan_type TEXT NOT NULL,
            threat_score INTEGER DEFAULT 0,
            findings TEXT,
            scanned_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()


DB_PATH = _db_path()


class EscalationLevel(str, Enum):
    SUPPRESSED = "suppressed"
    NOTIFY = "notify"
    ALERT = "alert"
    ESCALATE = "escalate"
    EMERGENCY = "emergency"


@dataclass
class AlertRecord:
    id: int
    entry_id: int
    alert_type: AlertType
    severity: AlertSeverity
    message: str
    created_at: str
    first_seen: str
    last_seen: str
    findings: int = 0
    resolved: bool = False
    suppressed: bool = False
    escalated: bool = False
    occurrence_count: int = 1


# ── Deduplication ──────────────────────────────────────────────────────────
def _fingerprint(alert_type: AlertType, entry_id: int, message: str, **extra) -> str:
    """Create a stable fingerprint for deduplication."""
    components = [
        str(alert_type.value),
        str(entry_id),
        message.lower().strip(),
    ]
    for key in sorted(extra.keys()):
        val = str(extra[key]).lower()
        if val:
            components.append(f"{key}={val}")
    fingerprint_input = "|".join(components)
    return hashlib.sha256(fingerprint_input.encode()).hexdigest()[:24]


def _load_recent_alerts(hours: int = 24) -> list[AlertRecord]:
    """Load recent alerts from DB for deduplication check."""
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    cur.execute(
        "SELECT * FROM alerts WHERE created_at >= ? AND suppressed = 0 ORDER BY created_at DESC",
        (cutoff,),
    )
    rows = cur.fetchall()
    conn.close()
    return [
        AlertRecord(
            id=r["id"],
            entry_id=r["entry_id"],
            alert_type=AlertType(r["alert_type"]),
            severity=AlertSeverity(r["severity"]),
            message=r["message"],
            findings=r["findings"],
            resolved=bool(r["resolved"]),
            suppressed=bool(r["suppressed"]),
            escalated=bool(r["escalated"]),
            created_at=r["created_at"],
            first_seen=r["created_at"],
            last_seen=r["created_at"],
            occurrence_count=1,
        )
        for r in rows
    ]


def is_duplicate(alert_type: AlertType, entry_id: int, message: str, **extra) -> bool:
    """Check if an alert with the same fingerprint was fired in the last 24h."""
    fp = _fingerprint(alert_type, entry_id, message, **extra)
    conn = sqlite3.connect(_db_path())
    cur = conn.cursor()
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
    cur.execute(
        "SELECT COUNT(*) FROM alerts WHERE "
        "alert_type = ? AND entry_id = ? AND message = ? AND created_at >= ?",
        (alert_type.value, entry_id, message, cutoff),
    )
    count = cur.fetchone()[0]
    conn.close()
    return count > 0


def mark_resolved(alert_id: int) -> dict:
    """Mark an alert as resolved."""
    conn = sqlite3.connect(_db_path())
    cur = conn.cursor()
    cur.execute("UPDATE alerts SET resolved = 1 WHERE id = ?", (alert_id,))
    conn.commit()
    affected = cur.rowcount
    conn.close()
    return {"status": "resolved" if affected else "not_found", "alert_id": alert_id}


# ── Suppression ──────────────────────────────────────────────────────────────
SUPPRESSION_RULES: dict[AlertType, dict] = {
    AlertType.TLS_EXPIRING: {
        "window_hours": 72,
        "max_count": 2,
        "suppress_after": 2,
        "reason": "TLS warnings sent every 72h, max 2 before expiry",
    },
    AlertType.PORT_EXPOSED: {
        "window_hours": 168,
        "max_count": 1,
        "suppress_after": 1,
        "reason": "Port exposure is persistent — no need to re-alert every hour",
    },
    AlertType.DNS_CHANGE: {
        "window_hours": 24,
        "max_count": 1,
        "suppress_after": 1,
        "reason": "DNS changes are significant events — alert once per day",
    },
}


def should_suppress(alert_type: AlertType, entry_id: int, message: str, **extra) -> tuple[bool, str]:
    """
    Apply suppression rules to prevent alert fatigue.
    Returns (should_suppress, reason).

    Suppression is based on alert TYPE + ENTRY only (message is excluded)
    so that repeated alerts with varying messages still count toward suppression.
    Deduplication (is_duplicate) uses the full fingerprint including message.
    """
    rule = SUPPRESSION_RULES.get(alert_type)
    if not rule:
        return False, ""

    # Fingerprint WITHOUT message for suppression counting
    fp = _fingerprint(alert_type, entry_id, "", **extra)
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=rule["window_hours"])).isoformat()

    # Count alerts by type+entry (not by exact message match)
    cur.execute(
        "SELECT COUNT(*) FROM alerts WHERE alert_type = ? AND entry_id = ? AND created_at >= ?",
        (alert_type.value, entry_id, cutoff),
    )
    count = cur.fetchone()[0]
    conn.close()

    if count >= rule["suppress_after"]:
        return True, rule["reason"]

    return False, ""


# ── Escalation Logic ────────────────────────────────────────────────────────
ESCALATION_THRESHOLDS: dict[AlertSeverity, tuple[int, EscalationLevel]] = {
    AlertSeverity.CRITICAL: (0, EscalationLevel.EMERGENCY),
    AlertSeverity.HIGH: (3, EscalationLevel.ESCALATE),
    AlertSeverity.MEDIUM: (5, EscalationLevel.ALERT),
    AlertSeverity.LOW: (10, EscalationLevel.NOTIFY),
}


def compute_escalation(
    alert_type: AlertType,
    severity: AlertSeverity,
    entry_id: int,
    occurrence_count: int = 1,
) -> tuple[EscalationLevel, str]:
    """
    Determine escalation level based on severity and recurrence.
    Also escalates if the same type fires repeatedly across the entry's history.
    """
    # Base escalation from severity
    min_occurrences, base_escalation = ESCALATION_THRESHOLDS.get(
        severity, (999, EscalationLevel.SUPPRESSED)
    )

    if occurrence_count >= min_occurrences:
        if severity == AlertSeverity.CRITICAL:
            return EscalationLevel.EMERGENCY, "Critical alert — emergency notification"
        if severity == AlertSeverity.HIGH:
            return EscalationLevel.ESCALATE, f"Repeated HIGH alert ({occurrence_count}x) — escalating"
        if severity == AlertSeverity.MEDIUM:
            return EscalationLevel.ALERT, f"Multiple MEDIUM alerts ({occurrence_count}x) — alerting"
        return EscalationLevel.NOTIFY, "Low-severity pattern detected — notifying"

    # Suppress repeated LOW severity
    if severity == AlertSeverity.LOW and occurrence_count > 5:
        return EscalationLevel.SUPPRESSED, "Too many LOW alerts — suppressing"

    # Suppress repeated CRITICAL beyond emergency threshold
    if severity == AlertSeverity.CRITICAL and occurrence_count > 3:
        return EscalationLevel.EMERGENCY, "Critical alert repeating — still emergency"

    return base_escalation, f"Base escalation for {severity.value} alert"


def get_entry_alert_count(entry_id: int, alert_type: AlertType, hours: int = 24) -> int:
    """Count how many times a specific alert type has fired for an entry recently."""
    conn = sqlite3.connect(_db_path())
    cur = conn.cursor()
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    cur.execute(
        "SELECT COUNT(*) FROM alerts WHERE entry_id = ? AND alert_type = ? AND created_at >= ?",
        (entry_id, alert_type.value, cutoff),
    )
    count = cur.fetchone()[0]
    conn.close()
    return count


# ── Alert Creation with Deduplication + Escalation ───────────────────────────
def create_alert(
    entry_id: int,
    alert_type: AlertType,
    severity: AlertSeverity,
    message: str,
    findings: int = 0,
    **extra_context,
) -> dict:
    """
    Create an alert, applying deduplication, suppression, and escalation.
    Returns the alert dict or a suppression notice.
    """
    _ensure_db()
    # Check suppression first
    suppressed, reason = should_suppress(alert_type, entry_id, message, **extra_context)
    if suppressed:
        return {
            "status": "suppressed",
            "reason": reason,
            "alert_type": alert_type.value,
            "entry_id": entry_id,
        }

    # Check deduplication
    if is_duplicate(alert_type, entry_id, message, **extra_context):
        return {
            "status": "duplicate",
            "alert_type": alert_type.value,
            "entry_id": entry_id,
            "message": "Alert already fired recently",
        }

    # Count occurrences for escalation
    occurrence_count = get_entry_alert_count(entry_id, alert_type) + 1
    escalation_level, escalation_reason = compute_escalation(
        alert_type, severity, entry_id, occurrence_count
    )

    if escalation_level == EscalationLevel.SUPPRESSED:
        return {
            "status": "suppressed",
            "reason": escalation_reason,
            "alert_type": alert_type.value,
            "entry_id": entry_id,
        }

    # Persist
    conn = sqlite3.connect(_db_path())
    cur = conn.cursor()
    now = datetime.now(timezone.utc).isoformat()
    cur.execute(
        """
        INSERT INTO alerts (entry_id, alert_type, severity, message, findings, escalated, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (entry_id, alert_type.value, severity.value, message, findings, escalation_level != EscalationLevel.NOTIFY, now),
    )
    conn.commit()
    alert_id = cur.lastrowid
    conn.close()

    return {
        "status": "created",
        "alert_id": alert_id,
        "alert_type": alert_type.value,
        "severity": severity.value,
        "escalation": escalation_level.value,
        "escalation_reason": escalation_reason,
        "occurrence_count": occurrence_count,
        "entry_id": entry_id,
        "message": message,
    }


def send_slack_alert(
    message: str,
    severity: str = "INFO",
    fields: list[dict] | None = None,
    alert_type: AlertType = AlertType.BREACH_FOUND,
    **extra,
) -> dict:
    """
    Send an alert notification to Slack via Incoming Webhook.
    Reads SLACK_WEBHOOK_URL from environment.
    """
    webhook_url = os.environ.get("SLACK_WEBHOOK_URL", "")
    if not webhook_url:
        return {"status": "error", "message": "SLACK_WEBHOOK_URL environment variable not set"}

    color_map = {
        "CRITICAL": "#ff0000",
        "HIGH": "#ff6600",
        "MEDIUM": "#ffcc00",
        "LOW": "#36a64f",
        "INFO": "#999999",
    }
    color = color_map.get(severity.upper(), "#999999")

    payload = {
        "attachments": [{
            "color": color,
            "blocks": [
                {
                    "type": "section",
                    "text": {
                        "type": "mrkdwn",
                        "text": f"🚩 *RedFlag Alert*\n{message}",
                    },
                },
                {
                    "type": "context",
                    "elements": [
                        {
                            "type": "mrkdwn",
                            "text": f"Severity: `{severity}` | Type: `{alert_type.value}` | {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}",
                        }
                    ],
                },
            ],
        }]
    }

    if fields:
        section_text = ""
        for f in fields:
            section_text += f"• *{f.get('title', '')}*: {f.get('value', '')}\n"
        if section_text:
            payload["attachments"][0]["blocks"].insert(
                1,
                {"type": "section", "text": {"type": "mrkdwn", "text": section_text}}
            )

    try:
        import requests
        resp = requests.post(webhook_url, json=payload, timeout=10)
        if resp.status_code == 200:
            return {"status": "sent", "channel": "slack"}
        return {"status": "error", "message": f"Slack returned {resp.status_code}: {resp.text[:200]}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


def send_teams_alert(
    message: str,
    severity: str = "INFO",
    facts: list[dict] | None = None,
    alert_type: AlertType = AlertType.BREACH_FOUND,
    **extra,
) -> dict:
    """
    Send an alert notification to Microsoft Teams via Incoming Webhook.
    Reads TEAMS_WEBHOOK_URL from environment.
    """
    webhook_url = os.environ.get("TEAMS_WEBHOOK_URL", "")
    if not webhook_url:
        return {"status": "error", "message": "TEAMS_WEBHOOK_URL environment variable not set"}

    theme_map = {
        "CRITICAL": "Attention",
        "HIGH": "Urgent",
        "MEDIUM": "Warning",
        "LOW": "Informational",
        "INFO": "Informational",
    }
    theme_color = {
        "CRITICAL": "ff0000",
        "HIGH": "ff6600",
        "MEDIUM": "ffcc00",
        "LOW": "36a64f",
        "INFO": "999999",
    }.get(severity.upper(), "999999")

    sections = [
        {
            "activityTitle": "🚩 RedFlag Security Alert",
            "activitySubtitle": f"Severity: **{severity}** | Type: {alert_type.value}",
            "facts": [
                {"name": "Message", "value": message},
                {"name": "Timestamp", "value": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")},
            ],
        }
    ]
    if facts:
        sections[0]["facts"].extend([{"name": f.get("title", ""), "value": f.get("value", "")} for f in facts])

    payload = {
        "type": "message",
        "attachments": [{
            "contentType": "application/vnd.microsoft.teams.card.o365activity",
            "content": {
                "sections": [
                    {
                        "activityTitle": f"🚩 **RedFlag Alert — {severity}**",
                        "activitySubtitle": f"Type: {alert_type.value}",
                        "facts": [
                            {"name": "Message", "value": message},
                            {"name": "Timestamp", "value": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")},
                        ],
                    }
                ],
            },
        }],
    }

    if facts:
        payload["attachments"][0]["content"]["sections"][0]["facts"].extend(
            [{"name": f.get("title", ""), "value": f.get("value", "")} for f in facts]
        )

    try:
        import requests
        resp = requests.post(webhook_url, json=payload, timeout=10)
        if resp.status_code == 200 or resp.status_code == 202:
            return {"status": "sent", "channel": "teams"}
        return {"status": "error", "message": f"Teams returned {resp.status_code}: {resp.text[:200]}"}
    except Exception as e:
        return {"status": "error", "message": str(e)}


def get_configured_channels() -> dict:
    """Return which alert channels are currently configured (webhook URLs present)."""
    return {
        "slack": bool(os.environ.get("SLACK_WEBHOOK_URL", "")),
        "teams": bool(os.environ.get("TEAMS_WEBHOOK_URL", "")),
        "telegram": bool(os.environ.get("TELEGRAM_BOT_TOKEN", "")),
    }


# ── Unresolved Alerts Query ────────────────────────────────────────────────
def get_unresolved_alerts(entry_id: Optional[int] = None, limit: int = 50) -> list[AlertRecord]:
    """Get unresolved alerts, optionally filtered by entry."""
    _ensure_db()
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    if entry_id:
        cur.execute(
            "SELECT * FROM alerts WHERE resolved = 0 AND entry_id = ? ORDER BY created_at DESC LIMIT ?",
            (entry_id, limit),
        )
    else:
        cur.execute(
            "SELECT * FROM alerts WHERE resolved = 0 ORDER BY created_at DESC LIMIT ?",
            (limit,),
        )
    rows = cur.fetchall()
    conn.close()
    return [
        AlertRecord(
            id=r["id"],
            entry_id=r["entry_id"],
            alert_type=AlertType(r["alert_type"]),
            severity=AlertSeverity(r["severity"]),
            message=r["message"],
            findings=r["findings"],
            resolved=bool(r["resolved"]),
            suppressed=bool(r["suppressed"]),
            escalated=bool(r["escalated"]),
            created_at=r["created_at"],
            first_seen=r["created_at"],
            last_seen=r["created_at"],
            occurrence_count=1,
        )
        for r in rows
    ]


def get_alert_summary() -> dict:
    """Get alert summary stats."""
    conn = sqlite3.connect(_db_path())
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) as total, SUM(CASE WHEN resolved = 0 THEN 1 ELSE 0 END) as unresolved FROM alerts")
    row = cur.fetchone()
    total = row["total"]
    unresolved = row["unresolved"]

    cur.execute(
        "SELECT severity, COUNT(*) as count FROM alerts WHERE resolved = 0 GROUP BY severity"
    )
    by_severity = {r["severity"]: r["count"] for r in cur.fetchall()}
    conn.close()

    return {
        "total": total,
        "unresolved": unresolved,
        "by_severity": by_severity,
    }


def resolve_all_alerts(entry_id: Optional[int] = None) -> dict:
    """Resolve all alerts for a given entry, or all alerts if entry_id is None."""
    conn = sqlite3.connect(_db_path())
    cur = conn.cursor()
    if entry_id is not None:
        cur.execute("UPDATE alerts SET resolved=1 WHERE entry_id=?", (entry_id,))
    else:
        cur.execute("UPDATE alerts SET resolved=1 WHERE resolved=0")
    conn.commit()
    affected = cur.rowcount
    conn.close()
    return {"status": "resolved", "count": affected}


if __name__ == "__main__":
    log.info("=== Deduplication Test ===")
    # Simulate two identical alerts
    r1 = create_alert(
        entry_id=1,
        alert_type=AlertType.TLS_EXPIRING,
        severity=AlertSeverity.MEDIUM,
        message="TLS cert expires in 10 days",
        findings=1,
    )
    log.info(f"  Alert 1: {r1['status']}")
    r2 = create_alert(
        entry_id=1,
        alert_type=AlertType.TLS_EXPIRING,
        severity=AlertSeverity.MEDIUM,
        message="TLS cert expires in 10 days",
        findings=1,
    )
    log.info(f"  Alert 2 (dup): {r2['status']}")

    log.info("\n=== Escalation Test ===")
    for i in range(1, 6):
        esc, reason = compute_escalation(
            AlertType.BREACH_FOUND, AlertSeverity.HIGH, entry_id=1, occurrence_count=i
        )
        log.info(f"  Occurrence {i}: {esc.value} — {reason}")

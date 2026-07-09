#!/usr/bin/env python3
"""
RedFlag Smoke Tests — Core Logic Tests
"""
import pytest, sys, os, sqlite3
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from alerts.triage import (
    triage_alert, triage_breach, triage_darkweb_hit, triage_tls_expiring,
    triage_phishing, AlertType, AlertSeverity,
    MITRETactic, get_mitre_tactics,
)
from monitor.alerter import (
    compute_escalation, is_duplicate, should_suppress,
    create_alert, get_unresolved_alerts, mark_resolved,
    AlertType as AType, AlertSeverity as ASev, EscalationLevel,
)


class TestTriage:
    def test_triage_breach_high(self):
        r = triage_breach(breach_count=3, data_types=["password", "email", "phone"])
        assert r.severity == AlertSeverity.HIGH

    def test_triage_breach_low(self):
        r = triage_breach(breach_count=1, data_types=["name"])
        assert r.severity in (AlertSeverity.LOW, AlertSeverity.MEDIUM)

    def test_triage_breach_critical_sensitive_data(self):
        r = triage_breach(breach_count=2, data_types=["social_security_number", "passport"])
        assert r.severity == AlertSeverity.CRITICAL

    def test_triage_tls_expiring_critical(self):
        r = triage_tls_expiring(days_to_expiry=5)
        assert r.severity == AlertSeverity.CRITICAL
        assert "expires in 5 days" in r.summary

    def test_triage_tls_ok(self):
        r = triage_tls_expiring(days_to_expiry=90)
        assert r.severity == AlertSeverity.LOW

    def test_triage_darkweb_hit_high(self):
        r = triage_darkweb_hit(hit_count=5, critical_count=1, high_count=2)
        assert r.severity == AlertSeverity.HIGH

    def test_triage_darkweb_hit_none(self):
        r = triage_darkweb_hit(hit_count=0, critical_count=0, high_count=0)
        assert r.severity == AlertSeverity.LOW

    def test_triage_phishing_high(self):
        r = triage_phishing(phishing_score=80, verdict="CONFIRMED_PHISHING", indicators=[])
        assert r.severity == AlertSeverity.CRITICAL

    def test_mitre_spear_phishing(self):
        tactics = get_mitre_tactics(AlertType.SPEAR_PHISHING)
        assert MITRETactic.INITIAL_ACCESS in tactics

    def test_mitre_port_exposed(self):
        tactics = get_mitre_tactics(AlertType.PORT_EXPOSED)
        assert len(tactics) >= 1

    def test_mitre_breach_found(self):
        tactics = get_mitre_tactics(AlertType.BREACH_FOUND)
        assert len(tactics) >= 1

    def test_generic_alert_dispatch(self):
        r = triage_alert(AlertType.BREACH_FOUND, breach_count=3, data_types=["password", "email"])
        assert r.severity == AlertSeverity.HIGH

    def test_unknown_alert_type_default(self):
        r = triage_alert(AlertType.SCORE_THRESHOLD, score=10, threshold=50)
        assert r.severity == AlertSeverity.LOW


class TestAlerter:
    @pytest.fixture(autouse=True)
    def setup_db(self, tmp_path, monkeypatch):
        self.db = str(tmp_path / "test_alerts.db")
        monkeypatch.setenv("REDFLAG_DB", self.db)
        conn = sqlite3.connect(self.db)
        conn.executescript("""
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
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            );
            CREATE TABLE IF NOT EXISTS alert_suppressions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fingerprint TEXT UNIQUE,
                suppress_until TEXT
            );
        """)
        conn.commit()
        conn.close()
        yield
        if os.path.exists(self.db):
            os.remove(self.db)

    def test_escalation_critical(self):
        esc, reason = compute_escalation(AType.BREACH_FOUND, ASev.CRITICAL, entry_id=1)
        assert esc == EscalationLevel.EMERGENCY

    def test_escalation_high_first(self):
        esc, reason = compute_escalation(AType.BREACH_FOUND, ASev.HIGH, entry_id=1, occurrence_count=1)
        assert esc == EscalationLevel.ESCALATE

    def test_escalation_repeated_high(self):
        esc, reason = compute_escalation(AType.BREACH_FOUND, ASev.HIGH, entry_id=1, occurrence_count=3)
        assert esc == EscalationLevel.ESCALATE
        assert "3x" in reason

    def test_escalation_low_suppressed(self):
        esc, reason = compute_escalation(AType.DARKWEB_HIT, ASev.LOW, entry_id=1, occurrence_count=3)
        assert esc == EscalationLevel.NOTIFY

    def test_is_duplicate_false_fresh(self):
        result = is_duplicate(AType.BREACH_FOUND, entry_id=1, message="fresh alert")
        assert result is False

    def test_suppression_rule_exists(self):
        """TLS_EXPIRING has a suppression rule defined."""
        suppressed, reason = should_suppress(AType.TLS_EXPIRING, entry_id=1, message="test")
        # No prior alerts in window → not suppressed (count=0, threshold=2)
        assert suppressed is False

    def test_suppression_triggers_after_threshold(self):
        """After 2 TLS alerts, a 3rd should be suppressed."""
        # Use a fixed recent timestamp to ensure it's within the suppression window
        recent_time = (datetime.now(timezone.utc) - timedelta(hours=24)).isoformat()
        conn = sqlite3.connect(self.db)
        for i, days in enumerate([5, 3]):
            conn.execute(
                "INSERT INTO alerts (entry_id, alert_type, severity, message, findings, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (4, "tls_expiring", "MEDIUM", f"TLS cert expires in {days} days", 1, recent_time),
            )
        conn.commit()
        conn.close()

        # 3rd alert for entry_id=4 should be suppressed (count=2 >= threshold=2)
        suppressed, reason = should_suppress(AType.TLS_EXPIRING, entry_id=4, message="TLS cert C expires in 1 day")
        assert suppressed is True
        assert "TLS" in reason

    def test_create_and_resolve_alert(self):
        result = create_alert(1, AType.BREACH_FOUND, ASev.HIGH, "test message", findings=1)
        assert result["status"] == "created"
        alerts = get_unresolved_alerts(entry_id=1)
        assert len(alerts) >= 1
        mark_result = mark_resolved(alerts[0].id)
        assert mark_result["status"] == "resolved"

    def test_mark_resolved_not_found(self):
        result = mark_resolved(alert_id=999)
        assert result["status"] == "not_found"

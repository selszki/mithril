#!/usr/bin/env python3
"""
Sentinel Alert Routing
Routes alerts to configured notification channels: Telegram, email, PagerDuty.
Pluggable: add new channels by implementing the `AlertChannel` protocol.
"""
import os, logging
from typing import Optional
from dataclasses import dataclass

logger = logging.getLogger("sentinel.alerts")


@dataclass
class Alert:
    rule_id: str
    rule_name: str
    severity: str
    message: str
    mitre_tactics: list[str]
    mitre_techniques: list[str]
    tags: list[str]
    event_count: int
    source_count: int
    first_seen: str
    last_seen: str


class AlertChannel:
    """Protocol for alert routing channels."""
    def send(self, alert: Alert, alert_id: int) -> bool:
        raise NotImplementedError


class TelegramChannel(AlertChannel):
    """Send alerts via Telegram bot."""
    def __init__(self, bot_token: str = "", chat_id: str = ""):
        self.bot_token = bot_token or os.environ.get("SENTINEL_TELEGRAM_BOT_TOKEN", "")
        self.chat_id = chat_id or os.environ.get("SENTINEL_TELEGRAM_CHAT_ID", "")

    def send(self, alert: Alert, alert_id: int) -> bool:
        if not self.bot_token or not self.chat_id:
            logger.debug("Telegram not configured, skipping")
            return False
        import requests
        emoji = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🔵"}.get(alert.severity, "⚪")
        text = (
            f"{emoji} *Sentinel Alert*\n"
            f"*Rule:* {alert.rule_name}\n"
            f"*Severity:* {alert.severity.upper()}\n"
            f"*Message:* {alert.message}\n"
            f"*Events:* {alert.event_count} | *ID:* `{alert_id}`"
        )
        if alert.mitre_tactics:
            text += f"\n*MITRE:* {', '.join(alert.mitre_tactics)}"
        try:
            resp = requests.post(
                f"https://api.telegram.org/bot{self.bot_token}/sendMessage",
                json={"chat_id": self.chat_id, "text": text, "parse_mode": "Markdown"},
                timeout=10,
            )
            return resp.status_code == 200
        except Exception as e:
            logger.error(f"Telegram send failed: {e}")
            return False


class EmailChannel(AlertChannel):
    """Send alerts via SMTP email."""
    def __init__(self, smtp_host: str = "", smtp_port: int = 587,
                 smtp_user: str = "", smtp_pass: str = "",
                 from_addr: str = "", to_addrs: list[str] = None):
        self.smtp_host = smtp_host or os.environ.get("SENTINEL_SMTP_HOST", "")
        self.smtp_port = smtp_port or int(os.environ.get("SENTINEL_SMTP_PORT", "587"))
        self.smtp_user = smtp_user or os.environ.get("SENTINEL_SMTP_USER", "")
        self.smtp_pass = smtp_pass or os.environ.get("SENTINEL_SMTP_PASS", "")
        self.from_addr = from_addr or os.environ.get("SENTINEL_EMAIL_FROM", "sentinel@localhost")
        self.to_addrs = to_addrs or os.environ.get("SENTINEL_EMAIL_TO", "").split(",")

    def send(self, alert: Alert, alert_id: int) -> bool:
        if not self.smtp_host or not self.to_addrs:
            logger.debug("Email not configured, skipping")
            return False
        import smtplib, email.text, email.mime.multipart
        msg = email.mime.multipart.MIMEMultipart()
        msg["From"] = self.from_addr
        msg["To"] = ", ".join(self.to_addrs)
        msg["Subject"] = f"[{alert.severity.upper()}] Sentinel Alert: {alert.rule_name}"
        body = (
            f"Sentinel Security Alert\n"
            f"============================\n"
            f"Rule: {alert.rule_name}\n"
            f"Severity: {alert.severity.upper()}\n"
            f"Message: {alert.message}\n"
            f"Events: {alert.event_count}\n"
            f"MITRE Tactics: {', '.join(alert.mitre_tactics)}\n"
            f"MITRE Techniques: {', '.join(alert.mitre_techniques)}\n"
            f"Alert ID: {alert_id}\n"
        )
        msg.attach(email.text.MIMEText(body, "plain"))
        try:
            server = smtplib.SMTP(self.smtp_host, self.smtp_port)
            server.starttls()
            if self.smtp_user:
                server.login(self.smtp_user, self.smtp_pass)
            server.sendmail(self.from_addr, self.to_addrs, msg.as_string())
            server.quit()
            return True
        except Exception as e:
            logger.error(f"Email send failed: {e}")
            return False


class PagerDutyChannel(AlertChannel):
    """Send alerts to PagerDuty Events API."""
    def __init__(self, routing_key: str = ""):
        self.routing_key = routing_key or os.environ.get("SENTINEL_PAGERDUTY_KEY", "")

    def send(self, alert: Alert, alert_id: int) -> bool:
        if not self.routing_key:
            logger.debug("PagerDuty not configured, skipping")
            return False
        import requests
        severity_map = {"critical": "critical", "high": "error", "medium": "warning", "low": "info"}
        payload = {
            "routing_key": self.routing_key,
            "event_action": "trigger",
            "payload": {
                "summary": f"{alert.rule_name}: {alert.message}",
                "source": f"sentinel-{alert.rule_id}",
                "severity": severity_map.get(alert.severity, "info"),
                "custom_details": {
                    "alert_id": alert_id,
                    "rule_id": alert.rule_id,
                    "event_count": alert.event_count,
                    "mitre_tactics": alert.mitre_tactics,
                },
            },
        }
        try:
            resp = requests.post(
                "https://events.pagerduty.com/v2/enqueue",
                json=payload, timeout=10,
            )
            return resp.status_code == 202
        except Exception as e:
            logger.error(f"PagerDuty send failed: {e}")
            return False


# ── Router ───────────────────────────────────────────────────────────────

CHANNELS: list[AlertChannel] = [
    TelegramChannel(),
    EmailChannel(),
    PagerDutyChannel(),
]


def route_alert(alert_dict: dict, alert_id: int) -> dict:
    """Route an alert to all configured channels. Returns routing results."""
    alert = Alert(**{k: v for k, v in alert_dict.items() if k in Alert.__dataclass_fields__})
    results = {}
    for channel in CHANNELS:
        name = channel.__class__.__name__
        try:
            success = channel.send(alert, alert_id)
            results[name] = "sent" if success else "failed"
        except Exception as e:
            results[name] = f"error: {e}"
            logger.error(f"{name} error: {e}")
    return results


def route_test(channel_name: str = "TelegramChannel") -> bool:
    """Send a test alert to a specific channel."""
    test_alert = Alert(
        rule_id="test", rule_name="Test Alert",
        severity="high", message="This is a Sentinel test alert",
        mitre_tactics=["test"], mitre_techniques=["T9999"],
        tags=["test"], event_count=1, source_count=1,
        first_seen="", last_seen="",
    )
    for channel in CHANNELS:
        if channel.__class__.__name__ == channel_name:
            return channel.send(test_alert, alert_id=0)
    return False


if __name__ == "__main__":
    print("[Sentinel] Alert routing configured channels:")
    for ch in CHANNELS:
        print(f"  - {ch.__class__.__name__}")
    print("\n[test] Telegram routing test:")
    print(f"  → {'sent' if route_test('TelegramChannel') else 'not configured / failed'}")

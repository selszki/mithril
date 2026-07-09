#!/usr/bin/env python3
"""Warden Notifications — alert delivery via Telegram, Slack, email, webhook, syslog."""
import os, json, smtplib
from email.mime.text import MIMEText
from typing import Optional
from dataclasses import dataclass


@dataclass
class AlertPayload:
    """Structured alert payload for notifications."""
    rule_id: str
    rule_name: str
    severity: str
    category: str
    message: str
    src_ip: str
    dst_ip: str
    dst_port: Optional[int]
    timestamp: str
    mitre_tactics: list[str]
    mitre_techniques: list[str]
    event_count: int
    enrichment: Optional[dict] = None


class Notifier:
    """
    Multi-channel alert delivery.
    
    Channels: Telegram, Slack, email (SMTP), webhook (HTTP POST), syslog.
    MITHRIL ethos: no vendor lock-in. Ships with open integrations only.
    """

    def __init__(self):
        self._channels: dict[str, bool] = {
            "telegram": bool(os.environ.get("WARDEN_TELEGRAM_BOT_TOKEN")),
            "slack": bool(os.environ.get("WARDEN_SLACK_WEBHOOK_URL")),
            "email": bool(os.environ.get("WARDEN_SMTP_HOST")),
            "webhook": bool(os.environ.get("WARDEN_WEBHOOK_URL")),
            "syslog": True,  # always available on Linux
        }

    def notify(self, payload: AlertPayload) -> dict:
        """Send alert to all configured channels. Returns delivery status per channel."""
        results = {}
        for channel, enabled in self._channels.items():
            if not enabled:
                continue
            try:
                if channel == "telegram":
                    results["telegram"] = self._telegram(payload)
                elif channel == "slack":
                    results["slack"] = self._slack(payload)
                elif channel == "email":
                    results["email"] = self._email(payload)
                elif channel == "webhook":
                    results["webhook"] = self._webhook(payload)
                elif channel == "syslog":
                    results["syslog"] = self._syslog(payload)
            except Exception as e:
                results[channel] = {"error": str(e)}
        return results

    def _telegram(self, payload: AlertPayload) -> dict:
        bot_token = os.environ.get("WARDEN_TELEGRAM_BOT_TOKEN")
        chat_id = os.environ.get("WARDEN_TELEGRAM_CHAT_ID")
        severity_icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "🔵"}
        icon = severity_icon.get(payload.severity, "⚪")
        text = (
            f"{icon} *[{payload.severity.upper()}]* {payload.rule_name}\n"
            f"📍 {payload.message}\n"
            f"🌐 {payload.src_ip} → {payload.dst_ip}:{payload.dst_port or '—'}\n"
            f"🏷️ `{payload.rule_id}` | MITRE: `{' '.join(payload.mitre_techniques)}`"
        )
        import requests
        r = requests.post(
            f"https://api.telegram.org/bot{bot_token}/sendMessage",
            json={"chat_id": chat_id, "text": text, "parse_mode": "Markdown"},
            timeout=10,
        )
        return r.json()

    def _slack(self, payload: AlertPayload) -> dict:
        webhook_url = os.environ["WARDEN_SLACK_WEBHOOK_URL"]
        color_map = {"critical": "#dc2626", "high": "#ea580c", "medium": "#ca8a04", "low": "#16a34a", "info": "#2563eb"}
        block = {
            "username": "Warden IDS",
            "attachments": [{
                "color": color_map.get(payload.severity, "#6b7280"),
                "title": f"[{payload.severity.upper()}] {payload.rule_name}",
                "text": payload.message,
                "fields": [
                    {"title": "Source", "value": payload.src_ip, "short": True},
                    {"title": "Destination", "value": f"{payload.dst_ip}:{payload.dst_port or '—'}", "short": True},
                    {"title": "Rule", "value": payload.rule_id, "short": True},
                    {"title": "MITRE", "value": " ".join(payload.mitre_techniques), "short": True},
                ],
                "footer": "Warden IDS",
                "ts": int(os.path.getmtime("/proc/self") or 0),
            }]
        }
        import requests
        r = requests.post(webhook_url, json=block, timeout=10)
        return {"status": r.status_code}

    def _email(self, payload: AlertPayload) -> dict:
        smtp_host = os.environ["WARDEN_SMTP_HOST"]
        smtp_port = int(os.environ.get("WARDEN_SMTP_PORT", "587"))
        smtp_user = os.environ.get("WARDEN_SMTP_USER", "")
        smtp_pass = os.environ.get("WARDEN_SMTP_PASS", "")
        from_addr = os.environ.get("WARDEN_EMAIL_FROM", "warden@localhost")
        to_addrs = os.environ.get("WARDEN_EMAIL_TO", "").split(",")

        body = f"""
Warden IDS Alert
================
Severity: {payload.severity.upper()}
Rule: {payload.rule_name} ({payload.rule_id})
Message: {payload.message}
Source: {payload.src_ip}
Destination: {payload.dst_ip}:{payload.dst_port or '—'}
Timestamp: {payload.timestamp}
MITRE: {' '.join(payload.mitre_techniques)}
Events: {payload.event_count}
        """.strip()
        msg = MIMEText(body)
        msg["Subject"] = f"[{payload.severity.upper()}] Warden: {payload.rule_name}"
        msg["From"] = from_addr
        msg["To"] = ", ".join(to_addrs)

        with smtplib.SMTP(smtp_host, smtp_port) as server:
            server.starttls()
            if smtp_user and smtp_pass:
                server.login(smtp_user, smtp_pass)
            server.sendmail(from_addr, to_addrs, msg.as_string())
        return {"status": "sent"}

    def _webhook(self, payload: AlertPayload) -> dict:
        webhook_url = os.environ["WARDEN_WEBHOOK_URL"]
        data = {
            "alert": {
                "rule_id": payload.rule_id, "rule_name": payload.rule_name,
                "severity": payload.severity, "category": payload.category,
                "message": payload.message, "src_ip": payload.src_ip,
                "dst_ip": payload.dst_ip, "dst_port": payload.dst_port,
                "timestamp": payload.timestamp,
                "mitre_tactics": payload.mitre_techniques,
                "mitre_techniques": payload.mitre_techniques,
                "event_count": payload.event_count,
            },
            "enrichment": payload.enrichment or {},
        }
        import requests
        r = requests.post(webhook_url, json=data, timeout=10)
        return {"status": r.status_code}

    def _syslog(self, payload: AlertPayload) -> dict:
        """Send alert as RFC5424 syslog message."""
        try:
            import logging.handlers
            logger = logging.getLogger("warden")
            logger.setLevel(logging.WARNING)
            if not logger.handlers:
                handler = logging.handlers.SysLogHandler(address="/dev/log")
                logger.addHandler(handler)
            logger.warning(
                f"WARDEN [{payload.rule_id}] [{payload.severity}] "
                f"{payload.src_ip} -> {payload.dst_ip}:{payload.dst_port or 0} "
                f"{payload.rule_name}: {payload.message}"
            )
            return {"status": "sent"}
        except Exception as e:
            return {"error": str(e)}

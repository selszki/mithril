"""Alert routing engine for Argus — Telegram + email with deduplication and rate limiting."""

from __future__ import annotations

import asyncio
import logging
import os
import smtplib
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from threading import Lock
from typing import TYPE_CHECKING

import httpx
from pydantic import BaseModel

from ..api.models import Alert, AlertChannel, AlertStatus, Finding, FindingSeverity, FindingSource

if TYPE_CHECKING:
    pass

logger = logging.getLogger(__name__)

MAX_ALERTS_PER_HOUR = 10
DEDUP_WINDOW_HOURS = 24
SEVERITY_ORDER = [
    FindingSeverity.CRITICAL, FindingSeverity.HIGH, FindingSeverity.MEDIUM,
    FindingSeverity.LOW, FindingSeverity.INFO
]
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITY_ORDER)}


class SeverityEscalation(BaseModel):
    severity: FindingSeverity
    last_alerted_at: datetime


class SlidingWindowRateLimiter:
    def __init__(self, max_per_hour: int = MAX_ALERTS_PER_HOUR):
        self.max_per_hour = max_per_hour
        self._windows: dict[str, list[datetime]] = defaultdict(list)
        self._lock = Lock()

    def _key(self, channel: AlertChannel, severity: FindingSeverity) -> str:
        return f"{channel.value}:{severity.value}"

    def is_allowed(self, channel: AlertChannel, severity: FindingSeverity) -> bool:
        key = self._key(channel, severity)
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(hours=1)
        with self._lock:
            self._windows[key] = [ts for ts in self._windows[key] if ts > cutoff]
            if len(self._windows[key]) >= self.max_per_hour:
                return False
            self._windows[key].append(now)
            return True

    def get_count(self, channel: AlertChannel, severity: FindingSeverity) -> int:
        key = self._key(channel, severity)
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(hours=1)
        with self._lock:
            self._windows[key] = [ts for ts in self._windows[key] if ts > cutoff]
            return len(self._windows[key])


def check_dedup(
    db_row: SeverityEscalation | None,
    severity: FindingSeverity,
) -> tuple[bool, str]:
    """
    Determine if an alert should be suppressed due to deduplication.
    Returns (should_suppress, reason).
    """
    now = datetime.now(timezone.utc)
    cutoff = now - timedelta(hours=DEDUP_WINDOW_HOURS)

    if db_row is None:
        return False, "new_cve"

    if db_row.last_alerted_at > cutoff:
        if SEVERITY_RANK.get(severity, 0) > SEVERITY_RANK.get(db_row.severity, 0):
            return False, f"severity_escalated_{db_row.severity.value}_to_{severity.value}"
        return True, "already_alerted_within_24h"

    return False, "dedup_window_expired"


TELEGRAM_MESSAGE_TEMPLATE = """🛡️ <b>Argus Alert</b>

<b>{cve_id}</b> — {severity}
{title}

💬 {description}

📊 CVSS: {cvss_score} | {cvss_vector}
🏷️ Source: {source}
🔗 {references}

🛠️ <b>Remediation:</b>
{remediation}
"""


def format_telegram_alert(finding: Finding, enrichment_data: dict | None = None) -> str:
    enrichment = enrichment_data or {}
    remediation = enrichment.get("remediation", "No remediation steps available yet.")
    expanded = enrichment.get("expanded_description", finding.description or "No description available.")
    references = "\n".join(f"• {r}" for r in (finding.references or [])[:3])
    return TELEGRAM_MESSAGE_TEMPLATE.format(
        cve_id=finding.cve_id,
        severity=finding.severity.value,
        title=finding.title,
        description=expanded,
        cvss_score=finding.cvss_score or "N/A",
        cvss_vector=finding.cvss_vector or "N/A",
        source=finding.source.value,
        references=references or "No references",
        remediation=remediation[:500] if len(remediation) > 500 else remediation,
    )


async def send_telegram_alert(
    message: str,
    bot_token: str | None = None,
    chat_id: str | None = None,
) -> tuple[bool, str]:
    bot_token = bot_token or os.environ.get("TELEGRAM_BOT_TOKEN", "")
    chat_id = chat_id or os.environ.get("TELEGRAM_CHAT_ID", "")
    if not bot_token or not chat_id:
        return False, "TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID not configured"
    url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
    payload = {
        "chat_id": chat_id,
        "text": message,
        "parse_mode": "HTML",
        "disable_web_page_preview": True,
    }
    try:
        async with httpx.AsyncClient(timeout=30.0) as client:
            response = await client.post(url, json=payload)
            data = response.json()
            if response.status_code != 200:
                return False, f"HTTP {response.status_code}: {data}"
            if not data.get("ok"):
                return False, f"Telegram API error: {data.get('description', 'unknown')}"
            return True, ""
    except httpx.TimeoutException:
        return False, "Telegram API timeout"
    except httpx.RequestError as e:
        return False, f"Network error: {e}"
    except Exception as e:
        return False, f"Unexpected error: {e}"


EMAIL_TEMPLATE = """<!DOCTYPE html>
<html>
<head><meta charset="utf-8"></head>
<body style="font-family: Arial, sans-serif; max-width: 700px; margin: 0 auto;">
<h2 style="color: #d32f2f;">🛡️ Argus Security Alert</h2>
<table style="width: 100%; border-collapse: collapse;">
<tr><td style="padding: 8px; font-weight: bold;">CVE ID</td>
    <td style="padding: 8px;"><a href="https://nvd.nist.gov/vuln/detail/{cve_id}">{cve_id}</a></td></tr>
<tr><td style="padding: 8px; font-weight: bold;">Severity</td>
    <td style="padding: 8px; color: {severity_color}; font-weight: bold;">{severity}</td></tr>
<tr><td style="padding: 8px; font-weight: bold;">CVSS Score</td><td style="padding: 8px;">{cvss_score}</td></tr>
<tr><td style="padding: 8px; font-weight: bold;">Source</td><td style="padding: 8px;">{source}</td></tr>
<tr><td style="padding: 8px; font-weight: bold;">Title</td><td style="padding: 8px;">{title}</td></tr>
</table>
<h3>Description</h3><p>{description}</p>
<h3>Remediation</h3><p>{remediation}</p>
<h3>References</h3><ul>{references}</ul>
<hr><p style="color: #666; font-size: 0.85em;">Generated by Argus Security Intelligence Platform.</p>
</body>
</html>"""

SEVERITY_COLORS = {
    "CRITICAL": "#d32f2f", "HIGH": "#f57c00", "MEDIUM": "#fbc02d", "LOW": "#388e3c", "INFO": "#1976d2",
}


def format_email_alert(finding: Finding, enrichment_data: dict | None = None) -> tuple[str, str, str]:
    enrichment = enrichment_data or {}
    remediation = enrichment.get("remediation", "No remediation steps available yet.")
    expanded = enrichment.get("expanded_description", finding.description or "No description available.")
    references_html = "".join(f"<li><a href=\"{r}\">{r}</a></li>" for r in (finding.references or [])[:10])
    subject = f"[{finding.severity.value}] {finding.cve_id} — {finding.title[:100]}"
    severity_color = SEVERITY_COLORS.get(finding.severity.value, "#333")
    html_body = EMAIL_TEMPLATE.format(
        cve_id=finding.cve_id, severity=finding.severity.value, severity_color=severity_color,
        cvss_score=finding.cvss_score or "N/A", source=finding.source.value, title=finding.title,
        description=expanded, remediation=remediation,
        references=references_html or "<li>No references</li>",
    )
    plain_body = f"Argus Alert — {finding.cve_id}\nSeverity: {finding.severity.value}\n{finding.title}\n\n{expanded}\n\nRemediation:\n{remediation}"
    return subject, html_body, plain_body


async def send_email_alert(
    subject: str, html_body: str, plain_body: str,
    smtp_host: str | None = None, smtp_port: int = 587,
    smtp_user: str | None = None, smtp_pass: str | None = None,
    from_addr: str | None = None, to_addr: str | None = None,
) -> tuple[bool, str]:
    smtp_host = smtp_host or os.environ.get("SMTP_HOST", "")
    smtp_user = smtp_user or os.environ.get("SMTP_USER", "")
    smtp_pass = smtp_pass or os.environ.get("SMTP_PASS", "")
    from_addr = from_addr or os.environ.get("ALERT_EMAIL_FROM", "")
    to_addr = to_addr or os.environ.get("ALERT_EMAIL_TO", "")
    if not all([smtp_host, smtp_user, smtp_pass, from_addr, to_addr]):
        return False, "SMTP configuration incomplete"
    try:
        loop = asyncio.get_event_loop()
        await loop.run_in_executor(
            None, _send_smtp_sync,
            smtp_host, smtp_port, smtp_user, smtp_pass, from_addr, to_addr,
            subject, html_body, plain_body,
        )
        return True, ""
    except Exception as e:
        return False, f"SMTP error: {e}"


def _send_smtp_sync(
    smtp_host: str, smtp_port: int, smtp_user: str, smtp_pass: str,
    from_addr: str, to_addr: str, subject: str, html_body: str, plain_body: str,
) -> None:
    with smtplib.SMTP(smtp_host, smtp_port, timeout=30) as server:
        server.ehlo()
        server.starttls()
        server.login(smtp_user, smtp_pass)
        msg = MIMEMultipart("alternative")
        msg["Subject"] = subject
        msg["From"] = from_addr
        msg["To"] = to_addr
        msg.attach(MIMEText(plain_body, "plain", "utf-8"))
        msg.attach(MIMEText(html_body, "html", "utf-8"))
        server.sendmail(from_addr, [to_addr], msg.as_string())


class Alerter:
    def __init__(self, db_pool=None):
        self._db_pool = db_pool
        self._rate_limiter = SlidingWindowRateLimiter(max_per_hour=MAX_ALERTS_PER_HOUR)
        self._dedup_cache: dict[str, SeverityEscalation] = {}
        self._cache_loaded = False
        logger.info("Alerter initialized (rate_limit=%d/h, dedup_window=%dh)", MAX_ALERTS_PER_HOUR, DEDUP_WINDOW_HOURS)

    async def send_alert(
        self, finding: Finding, channel: AlertChannel,
        enrichment_data: dict | None = None, skip_rate_limit: bool = False,
    ) -> Alert:
        alert = Alert(finding_id=finding.id, channel=channel, status=AlertStatus.PENDING)
        dedup_ok, dedup_reason = await self._check_dedup(finding)
        if not dedup_ok:
            alert.status = AlertStatus.FAILED
            alert.error = f"Deduplication suppressed: {dedup_reason}"
            return alert
        if not skip_rate_limit:
            if not self._rate_limiter.is_allowed(channel, finding.severity):
                alert.status = AlertStatus.FAILED
                alert.error = f"Rate limit exceeded for {finding.severity.value}"
                return alert
        if channel == AlertChannel.TELEGRAM:
            success, error = await self._send_telegram(finding, enrichment_data)
        elif channel == AlertChannel.EMAIL:
            success, error = await self._send_email(finding, enrichment_data)
        else:
            success, error = False, f"Unknown channel: {channel}"
        if success:
            alert.status = AlertStatus.SENT
            alert.sent_at = datetime.now(timezone.utc)
            await self._mark_dedup(finding)
        else:
            alert.status = AlertStatus.FAILED
            alert.error = error
        return alert

    async def send_test_alert(self, channel: AlertChannel, message: str) -> tuple[bool, str]:
        if channel == AlertChannel.TELEGRAM:
            return await send_telegram_alert(message)
        elif channel == AlertChannel.EMAIL:
            subject = "🛡️ Argus Test Alert"
            _, html, plain = format_email_alert(
                Finding(id="test", cve_id="CVE-TEST-0000", title="Test", severity=FindingSeverity.INFO, source=FindingSource.NVD),
                {"remediation": message, "expanded_description": message},
            )
            return await send_email_alert(subject, html, plain)
        return False, f"Unknown channel: {channel}"

    async def get_dedup_entry(self, cve_id: str) -> SeverityEscalation | None:
        await self._ensure_dedup_cache_loaded()
        return self._dedup_cache.get(cve_id.upper())

    async def _check_dedup(self, finding: Finding) -> tuple[bool, str]:
        entry = await self.get_dedup_entry(finding.cve_id)
        return check_dedup(entry, finding.severity)

    async def _mark_dedup(self, finding: Finding) -> None:
        key = finding.cve_id.upper()
        self._dedup_cache[key] = SeverityEscalation(
            severity=finding.severity,
            last_alerted_at=datetime.now(timezone.utc),
        )
        if self._db_pool:
            try:
                import aiomysql
                async with self._db_pool.acquire() as conn:
                    async with conn.cursor() as cur:
                        await cur.execute(
                            "INSERT INTO alert_dedup (cve_id, severity, last_alerted_at) VALUES (%s, %s, %s) "
                            "ON DUPLICATE KEY UPDATE severity=VALUES(severity), last_alerted_at=VALUES(last_alerted_at)",
                            (finding.cve_id, finding.severity.value, datetime.now(timezone.utc)),
                        )
                        await conn.commit()
            except Exception as e:
                logger.error("Failed to persist dedup entry: %s", e)

    async def _ensure_dedup_cache_loaded(self) -> None:
        if self._cache_loaded or not self._db_pool:
            return
        try:
            import aiomysql
            async with self._db_pool.acquire() as conn:
                async with conn.cursor(aiomysql.DictCursor) as cur:
                    await cur.execute("SELECT cve_id, severity, last_alerted_at FROM alert_dedup")
                    rows = await cur.fetchall()
                    for row in rows:
                        key = row["cve_id"].upper()
                        self._dedup_cache[key] = SeverityEscalation(
                            severity=FindingSeverity(row["severity"]),
                            last_alerted_at=row["last_alerted_at"],
                        )
                    self._cache_loaded = True
                    logger.info("Loaded %d dedup entries from MySQL", len(rows))
        except Exception as e:
            logger.warning("Failed to load dedup cache: %s", e)
            self._cache_loaded = True

    async def _send_telegram(self, finding: Finding, enrichment_data: dict | None) -> tuple[bool, str]:
        return await send_telegram_alert(format_telegram_alert(finding, enrichment_data))

    async def _send_email(self, finding: Finding, enrichment_data: dict | None) -> tuple[bool, str]:
        subject, html, plain = format_email_alert(finding, enrichment_data)
        return await send_email_alert(subject, html, plain)


_alerter_instance: Alerter | None = None


def get_alerter(db_pool=None) -> Alerter:
    global _alerter_instance
    if _alerter_instance is None:
        _alerter_instance = Alerter(db_pool)
    return _alerter_instance

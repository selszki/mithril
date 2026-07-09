#!/usr/bin/env python3
"""
Telegram Alert Service — CodeHunter
Sends formatted CVE and finding alerts via Telegram Bot API.
Supports: immediate (CRITICAL/HIGH), daily digest, weekly digest, on-demand.
Env: TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID
"""

import os, textwrap
from datetime import datetime, timezone
from typing import Optional

import requests


SEVERITY_STYLES = {
    "CRITICAL": {"icon": "🔴", "label": "CRITICAL"},
    "HIGH":     {"icon": "🟠", "label": "HIGH"},
    "MEDIUM":   {"icon": "🟡", "label": "MEDIUM"},
    "LOW":      {"icon": "🟢", "label": "LOW"},
    "INFO":     {"icon": "🔵", "label": "INFO"},
}


def _tg(method: str, data: dict = None) -> dict:
    token = os.environ.get("TELEGRAM_BOT_TOKEN")
    if not token:
        raise RuntimeError("TELEGRAM_BOT_TOKEN not set")
    url = f"https://api.telegram.org/bot{token}/{method}"
    resp = requests.post(url, data=data or {}, timeout=30)
    resp.raise_for_status()
    return resp.json()


def send_alert(chat_id: str, severity: str, title: str, body: str,
               cve_id: Optional[str] = None, cvss: Optional[float] = None,
               source: str = "nvd") -> dict:
    sev = SEVERITY_STYLES.get(severity.upper(), SEVERITY_STYLES["INFO"])
    icon = sev["icon"]
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    header = f"{icon} <b>{sev['label']}</b> — {title}\n"
    if cve_id:
        header += f"🆔 {cve_id}"
        if cvss:
            header += f" | 📊 CVSS {cvss:.1f}"
        header += "\n"
    header += f"📡 {source.upper()} | 🕐 {now}\n"

    wrapped = "\n".join(
        textwrap.wrap(line, width=80) or line
        for line in body.splitlines()
    )
    footer = "\n───\n🤖 CodeHunter | Mithril Security Cooperative"
    html = f"{header}\n<code>{wrapped}</code>{footer}"
    return _tg("sendMessage", {
        "chat_id": chat_id, "text": html,
        "parse_mode": "HTML", "disable_web_page_preview": True,
    })


def send_cve_digest(chat_id: str, cves: list[dict], period: str = "daily") -> dict:
    now = datetime.now(timezone.utc)
    header = f"📋 <b>CodeHunter CVE Digest — {period.upper()}</b>\n"
    header += f"🕐 {now.strftime('%Y-%m-%d %H:%M UTC')} | 📊 {len(cves)} CVE(s)\n"

    if not cves:
        return _tg("sendMessage", {
            "chat_id": chat_id,
            "text": f"{header}\n<i>No new CVEs matching your criteria.</i>",
            "parse_mode": "HTML",
        })

    blocks = [header]
    for i, cve in enumerate(cves[:20], 1):
        sev = cve.get("severity", "INFO")
        sev_icon = SEVERITY_STYLES.get(sev.upper(), SEVERITY_STYLES["INFO"])["icon"]
        cve_id = cve.get("cve_id", "")
        title = (cve.get("title") or cve_id or "Unknown")[:70]
        cvss = cve.get("cvss_score")
        cwe = cve.get("cwe_id", "")
        src = cve.get("source", "nvd")

        line = f"{i}. {sev_icon} <b>{cve_id}</b>"
        if cvss:
            line += f" CVSS {cvss:.1f}"
        line += f"\n   {title}"
        if cwe:
            line += f"\n   🛡️ {cwe}"
        line += f"\n   📡 {src}"
        blocks.append(line)

    if len(cves) > 20:
        blocks.append(f"\n<i>…and {len(cves) - 20} more CVEs</i>")

    blocks.append("\n🤖 CodeHunter | Mithril Security Cooperative")
    return _tg("sendMessage", {
        "chat_id": chat_id,
        "text": "\n\n".join(blocks),
        "parse_mode": "HTML",
    })


def send_findings_digest(chat_id: str, findings: list[dict],
                         program: str = "Bug Bounty Program") -> dict:
    now = datetime.now(timezone.utc)

    counts = {}
    for f in findings:
        sev = f.get("severity", "INFO")
        counts[sev] = counts.get(sev, 0) + 1

    summary = "".join(
        f"  {SEVERITY_STYLES.get(s, SEVERITY_STYLES['INFO'])['icon']} {s}: {c}\n"
        for s, c in counts.items() if c
    )

    header = f"🐞 <b>CodeHunter Scan Digest</b>\n"
    header += f"🕐 {now.strftime('%Y-%m-%d %H:%M UTC')} | "
    header += f"🔍 {len(findings)} finding(s) | {program}\n{summary}"

    if not findings:
        return _tg("sendMessage", {
            "chat_id": chat_id,
            "text": f"{header}\n<i>No new findings in this period.</i>",
            "parse_mode": "HTML",
        })

    blocks = [header]
    for i, f in enumerate(findings[:15], 1):
        sev = f.get("severity", "INFO")
        sev_icon = SEVERITY_STYLES.get(sev.upper(), SEVERITY_STYLES["INFO"])["icon"]
        title = (f.get("title") or "Unknown finding")[:70]
        cwe = f.get("cwe_id", "")
        scanner = f.get("scanner_source", "unknown")

        line = f"{i}. {sev_icon} <b>{title}</b>"
        if cwe:
            line += f" [{cwe}]"
        line += f"\n   🔍 {scanner}"
        blocks.append(line)

    blocks.append("\n🤖 CodeHunter | Mithril Security Cooperative")
    return _tg("sendMessage", {
        "chat_id": chat_id,
        "text": "\n\n".join(blocks),
        "parse_mode": "HTML",
    })


def dispatch_new_cves(chat_id: str, cves: list[dict], immediate: bool = True) -> None:
    """Smart dispatch: few critical/high → individual alerts, many → digest."""
    critical_high = [c for c in cves if c.get("severity") in ("CRITICAL", "HIGH")]
    if immediate and 0 < len(critical_high) <= 5:
        for cve in critical_high:
            try:
                send_alert(
                    chat_id=chat_id,
                    severity=cve.get("severity", "HIGH"),
                    title=(cve.get("title") or "New vulnerability")[:70],
                    body=cve.get("description", "")[:300],
                    cve_id=cve.get("cve_id"),
                    cvss=cve.get("cvss_score"),
                    source=cve.get("source", "nvd"),
                )
            except Exception as e:
                print(f"[!] Alert failed for {cve.get('cve_id')}: {e}")
    else:
        send_cve_digest(chat_id, cves, "daily")


if __name__ == "__main__":
    import argparse, sys
    p = argparse.ArgumentParser(description="CodeHunter Telegram Alert Service")
    p.add_argument("--chat-id", default=os.environ.get("TELEGRAM_CHAT_ID", ""),
                    help="Telegram chat ID (or TELEGRAM_CHAT_ID env var)")
    p.add_argument("--test", action="store_true", help="Send a test single alert")
    p.add_argument("--test-digest", action="store_true", help="Send a test CVE digest")
    args = p.parse_args()

    if not args.chat_id:
        print("[!] TELEGRAM_CHAT_ID required.")
        sys.exit(1)

    if args.test:
        r = send_alert(args.chat_id, "CRITICAL",
                       "Test Alert — CodeHunter Connected",
                       "Your Telegram alerts are working correctly.\nNo action needed.")
        print(f"[+] Test alert sent: {r.get('ok')}")

    elif args.test_digest:
        sample_cves = [
            {"cve_id": "CVE-2024-1234", "severity": "CRITICAL", "cvss_score": 9.8,
             "title": "SQL Injection in auth endpoint", "cwe_id": "CWE-89",
             "description": "Unsanitized input in login form allows SQL injection.",
             "source": "nvd"},
            {"cve_id": "CVE-2024-5678", "severity": "HIGH", "cvss_score": 8.1,
             "title": "SSRF via URL parameter", "cwe_id": "CWE-918",
             "description": "Server-side request forgery via the redirect_url parameter.",
             "source": "ghsa"},
        ]
        r = send_cve_digest(args.chat_id, sample_cves, "daily")
        print(f"[+] Test digest sent: {r.get('ok')}")

    else:
        print("[*] CodeHunter Telegram Alert Service")
        print("[*] Use: --test | --test-digest | import as module")
        print("[*] Functions: send_alert, send_cve_digest, send_findings_digest, dispatch_new_cves")

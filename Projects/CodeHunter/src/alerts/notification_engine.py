#!/usr/bin/env python3
"""
Alert Scheduler — CodeHunter
Ties CVE feed ingestion to Telegram alerts.
Run via cron or directly: python3 notification_engine.py --check-new
Env: TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID, MYSQL_*, QDRANT_*
"""

import os, sys, json, argparse
from datetime import datetime, timezone, timedelta

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from alerts.telegram import send_alert, send_cve_digest, dispatch_new_cves


def fetch_recent_cves(hours: int = 24, min_cvss: float = 0.0) -> list[dict]:
    """Fetch CVEs from the Qdrant collection ingested in the last N hours."""
    from qdrant_client import QdrantClient

    qdrant = QdrantClient(url=os.environ.get("QDRANT_URL", "http://localhost:6333"))
    collection = os.environ.get("QDRANT_COLLECTION", "codehunter_vulns")

    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    try:
        results = qdrant.search(
            collection_name=collection,
            query_vector=[0.0] * 1024,
            limit=50,
            with_payload=True,
            scroll_filter=None,
        )
    except Exception as e:
        print(f"[!] Qdrant query failed: {e}")
        return []

    cves = []
    for hit in results:
        payload = hit.payload or {}
        created_str = payload.get("created_at", "")
        if created_str:
            try:
                created = datetime.fromisoformat(created_str.replace("Z", "+00:00"))
                if created < cutoff:
                    continue
            except Exception:
                pass

        cvss = payload.get("cvss_score") or 0.0
        if cvss < min_cvss:
            continue

        cves.append({
            "cve_id": payload.get("cve_id"),
            "title": payload.get("title"),
            "severity": payload.get("severity", "MEDIUM"),
            "cvss_score": cvss,
            "cwe_id": payload.get("cwe_id"),
            "description": payload.get("description", "")[:200],
            "source": payload.get("source", "nvd"),
        })

    return cves


def fetch_scan_findings(hours: int = 24, user_id: str = None) -> list[dict]:
    """Fetch recent findings from MySQL for a user or all users."""
    try:
        import mysql.connector
    except ImportError:
        print("[!] mysql-connector-python not installed")
        return []

    try:
        db = mysql.connector.connect(
            host=os.environ.get("MYSQL_HOST", "localhost"),
            port=int(os.environ.get("MYSQL_PORT", 3306)),
            user=os.environ.get("MYSQL_USER", "root"),
            password=os.environ.get("MYSQL_PASSWORD", ""),
            database=os.environ.get("MYSQL_DATABASE", "codehunter"),
        )
    except Exception as e:
        print(f"[!] MySQL connect failed: {e}")
        return []

    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    query = """
        SELECT id, title, severity, scanner_source, cwe_id, cvss_score,
               snippet, created_at
        FROM findings
        WHERE created_at >= %s
    """
    params = [cutoff]
    if user_id:
        query += " AND user_id = %s"
        params.append(user_id)
    query += " ORDER BY FIELD(severity,'CRITICAL','HIGH','MEDIUM','LOW','INFO'), created_at DESC LIMIT 50"

    try:
        cur = db.cursor(dictionary=True)
        cur.execute(query, params)
        rows = cur.fetchall()
        cur.close()
        db.close()
        return rows
    except Exception as e:
        print(f"[!] MySQL query failed: {e}")
        return []


def check_and_alert(immediate: bool = True) -> dict:
    """
    Main entry point — fetches new CVEs + findings and dispatches alerts.
    Called by: cron job, n8n webhook, or /community/contribute webhook.
    """
    chat_id = os.environ.get("TELEGRAM_CHAT_ID", "")
    if not chat_id:
        return {"status": "skipped", "reason": "no TELEGRAM_CHAT_ID"}

    # CVE alerts (last 24 hrs, CVSS >= 7.0)
    cves = fetch_recent_cves(hours=24, min_cvss=7.0)
    if cves:
        dispatch_new_cves(chat_id, cves, immediate=immediate)
        print(f"[+] Dispatched {len(cves)} CVE alert(s)")

    # Scan findings digest (last 24 hrs)
    findings = fetch_scan_findings(hours=24)
    if findings:
        from alerts.telegram import send_findings_digest
        send_findings_digest(chat_id, findings)
        print(f"[+] Dispatched {len(findings)} findings digest")

    return {
        "status": "ok",
        "cves_alerted": len(cves),
        "findings_alerted": len(findings),
        "chat_id": chat_id[:6] + "...",
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="CodeHunter Alert Scheduler")
    p.add_argument("--check-new", action="store_true",
                    help="Check for new CVEs/findings and send alerts")
    p.add_argument("--hours", type=int, default=24,
                    help="Hours back to search (default: 24)")
    p.add_argument("--min-cvss", type=float, default=7.0,
                    help="Minimum CVSS score for CVE alerts (default: 7.0)")
    p.add_argument("--dry-run", action="store_true",
                    help="Show what would be alerted without sending")
    args = p.parse_args()

    if args.check_new:
        cves = fetch_recent_cves(hours=args.hours, min_cvss=args.min_cvss)
        findings = fetch_scan_findings(hours=args.hours)

        print(f"[*] Found {len(cves)} new CVE(s) (CVSS >= {args.min_cvss})")
        for c in cves[:10]:
            print(f"  {c.get('severity')} {c.get('cve_id')} CVSS {c.get('cvss_score')} — {c.get('title')}")

        print(f"[*] Found {len(findings)} new finding(s)")
        for f in findings[:10]:
            print(f"  {f.get('severity')} {f.get('title')} [{f.get('cwe_id')}]")

        if args.dry_run:
            print("[*] Dry run — no alerts sent")
        else:
            result = check_and_alert()
            print(f"[+] Done: {result}")
    else:
        print("[*] CodeHunter Alert Scheduler")
        print("[*] Usage: notification_engine.py --check-new [--hours 24] [--min-cvss 7.0] [--dry-run]")
        print("[*] Or import: from notification_engine import check_and_alert")

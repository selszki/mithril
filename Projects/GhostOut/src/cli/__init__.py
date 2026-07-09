#!/usr/bin/env python3
"""
GhostOut CLI — Full command suite for the privacy erasure platform.
Usage: ghostout <command> [options]
"""
import os, sys, json, argparse, textwrap, re
from datetime import datetime, timezone
from typing import Optional

BASE_URL = os.environ.get("GHOSTOUT_URL", "http://localhost:8030")
REDFLAG_DB = os.environ.get("GHOSTOUT_DB", "/tmp/ghostout.db")


def _get_key() -> Optional[str]:
    key = os.environ.get("GHOSTOUT_API_KEY", "")
    if key:
        return key
    # Try to load from config file
    config_path = os.path.expanduser("~/.ghostout/credentials")
    if os.path.exists(config_path):
        with open(config_path) as f:
            data = json.load(f)
            return data.get("api_key")


def _headers():
    key = _get_key()
    headers = {"Content-Type": "application/json"}
    if key:
        headers["X-API-Key"] = key
    return headers


def _get(url: str) -> dict:
    import httpx
    resp = httpx.get(f"{BASE_URL}{url}", headers=_headers(), timeout=15)
    resp.raise_for_status()
    return resp.json()


def _post(url: str, data: dict) -> dict:
    import httpx
    resp = httpx.post(f"{BASE_URL}{url}", json=data, headers=_headers(), timeout=15)
    resp.raise_for_status()
    return resp.json()


# ── Scan ───────────────────────────────────────────────────────────────────────

def cmd_scan(args):
    """Run a broker scan for an identity."""
    data = {}
    if args.email:
        data["email"] = args.email
    if args.phone:
        data["phone"] = args.phone
    if args.full_name:
        data["full_name"] = args.full_name

    if not data:
        print("Error: at least one of --email or --phone is required")
        sys.exit(1)

    print(f"[*] Starting broker scan...")
    result = _post("/scan", data)
    cid = result.get("campaign_id", "unknown")
    print(f"[+] Campaign: {cid}")
    print(f"    Status: {result.get('status', 'unknown')}")
    print(f"    Profiles found: {result.get('profiles_found', 0)}")
    high = result.get("high_risk", 0)
    medium = result.get("medium_risk", 0)
    low = result.get("low_risk", 0)
    print(f"    Risk: {high} high / {medium} medium / {low} low")
    if high > 0:
        print("\n[!] WARNING: High-risk broker profiles detected!")
    return cid


def cmd_monitor(args):
    """Add/remove/list monitored identities."""
    if args.subcommand == "add":
        data = {}
        if args.email:
            data["email"] = args.email
        if args.phone:
            data["phone"] = args.phone
        if not data:
            print("Error: --email or --phone required")
            sys.exit(1)
        result = _post("/monitor/add", data)
        print(f"[*] {result.get('status', 'ok')}")
        print(f"    Identity hash: {result.get('identity_hash', 'unknown')}")

    elif args.subcommand == "remove":
        if not args.identity_hash:
            print("Error: --identity-hash required")
            sys.exit(1)
        import httpx
        resp = httpx.delete(f"{BASE_URL}/monitor/{args.identity_hash}", headers=_headers(), timeout=15)
        resp.raise_for_status()
        print(f"[*] Removed from monitoring")

    elif args.subcommand == "list":
        result = _get("/monitor/status")
        items = result.get("monitored", [])
        if not items:
            print("No actively monitored identities.")
            return
        print(f"Monitored identities ({len(items)}):")
        for item in items:
            last = item.get("last_scan", "never")
            print(f"  {item['display_name']} — last scan: {last}")


# ── Removal ──────────────────────────────────────────────────────────────────────

def cmd_removal(args):
    """Generate and manage removal requests."""
    if args.subcommand == "generate":
        if not args.campaign_id:
            print("Error: --campaign-id required")
            sys.exit(1)
        result = _post(f"/removal/{args.campaign_id}/generate", {})
        reqs = result.get("requests", [])
        print(f"[+] Generated {len(reqs)} removal requests")
        for r in reqs:
            print(f"  [{r['status']}] {r['broker_name']} ({r['framework']})")

    elif args.subcommand == "submit":
        if not args.removal_campaign_id or not args.request_id:
            print("Error: --removal-campaign-id and --request-id required")
            sys.exit(1)
        result = _post(f"/removal/{args.removal_campaign_id}/submit/{args.request_id}", {})
        print(f"[*] {result.get('status', 'submitted')}")

    elif args.subcommand == "status":
        if not args.removal_campaign_id:
            print("Error: --removal-campaign-id required")
            sys.exit(1)
        result = _get(f"/removal/{args.removal_campaign_id}")
        pending = result.get("pending_count", 0)
        completed = result.get("completed_count", 0)
        denied = result.get("denied_count", 0)
        total = result.get("total_count", 0)
        print(f"Removal campaign: {args.removal_campaign_id}")
        print(f"  Total: {total}  |  Pending: {pending}  |  Completed: {completed}  |  Denied: {denied}")


# ── Alerts ──────────────────────────────────────────────────────────────────────

def cmd_alerts(args):
    """List and manage alerts."""
    if args.subcommand == "list":
        params = "?resolved=false" if args.unresolved else ""
        result = _get(f"/alerts{params}")
        alerts = result.get("alerts", [])
        if not alerts:
            print("No alerts.")
            return
        print(f"Alerts ({len(alerts)}):")
        for a in alerts:
            resolved = "✓" if a.get("resolved") else "✗"
            print(f"  [{resolved}] [{a['severity'].upper()}] {a['alert_type']}: {a['message'][:70]}")

    elif args.subcommand == "resolve":
        if not args.alert_id:
            print("Error: --alert-id required")
            sys.exit(1)
        import httpx
        resp = httpx.post(f"{BASE_URL}/alerts/{args.alert_id}/resolve", headers=_headers(), timeout=15)
        resp.raise_for_status()
        print(f"[*] Alert {args.alert_id} resolved")


# ── Dashboard ─────────────────────────────────────────────────────────────────

def cmd_dashboard(args):
    """Show threat dashboard summary."""
    result = _get("/dashboard/summary")
    print("=== GhostOut Dashboard ===")
    print(f"Total campaigns:     {result.get('total_campaigns', 0)}")
    print(f"Active monitored:   {result.get('active_monitored', 0)}")
    print(f"Profiles found:    {result.get('total_profiles_found', 0)}")
    print(f"Pending removals:  {result.get('pending_removals', 0)}")
    print(f"Completed removals:{result.get('completed_removals', 0)}")
    print(f"Denied removals:   {result.get('denied_removals', 0)}")


# ── Broker Registry ───────────────────────────────────────────────────────────

def cmd_brokers(args):
    """List broker registry."""
    cat = args.category
    url = f"/brokers?category={cat}" if cat else "/brokers"
    result = _get(url)
    brokers = result.get("brokers", [])
    print(f"Broker registry ({len(brokers)} brokers):")
    if args.category:
        print(f"  Category: {args.category}")
    for b in brokers:
        risk_emoji = {"high": "🔴", "medium": "🟡", "low": "🟢"}.get(b.get("scrape_difficulty", "low"), "⚪")
        verified = "✓" if b.get("requires_verification") else ""
        print(f"  {risk_emoji} {b['name']} [{b['id']}] — {b['category']} {verified}")


# ── Report ─────────────────────────────────────────────────────────────────────

def cmd_report(args):
    """Generate an HTML threat report."""
    from scanners.removal_generator import build_scan_summary
    import sqlite3

    conn = sqlite3.connect(REDFLAG_DB)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.execute("SELECT * FROM scan_campaigns ORDER BY created_at DESC LIMIT 1")
    campaign = dict(cur.fetchone()) if cur.fetchone() else None
    if not campaign:
        print("No campaigns found.")
        sys.exit(1)

    cur.execute("SELECT * FROM broker_profiles WHERE campaign_id=?", (campaign["id"],))
    profiles = [dict(r) for r in cur.fetchall()]
    conn.close()

    html = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>GhostOut Report</title></head>
<body style="font-family:system-ui;max-width:900px;margin:40px auto;background:#111;color:#eee;padding:30px">
<h1 style="color:#e53">🛡️ GhostOut Privacy Report</h1>
<p>Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}</p>
<h2>Scan Campaign: {campaign['id'][:12]}...</h2>
<p><strong>Status:</strong> {campaign['status']}</p>
<p><strong>Profiles found:</strong> {campaign['profiles_found']}</p>
<p><strong>High risk:</strong> {campaign['high_risk_count']}</p>
<h3>Broker Profiles</h3>
<table style="width:100%;border-collapse:collapse">
<tr style="background:#333"><th>Broker</th><th>Risk</th><th>Data Types</th></tr>
"""
    for p in profiles:
        html += f"""<tr style="border-bottom:1px solid #333">
<td>{p['broker_name']}</td><td>{p['risk_level']}</td><td>{p['data_types']}</td></tr>"""
    html += "</table></body></html>"

    path = args.output or "ghostout-report.html"
    with open(path, "w") as f:
        f.write(html)
    print(f"[+] Report saved to {path}")


# ── Config ─────────────────────────────────────────────────────────────────────

def cmd_config(args):
    """Show or set configuration."""
    if args.subcommand == "show":
        print(f"GHOSTOUT_URL:    {BASE_URL}")
        print(f"GHOSTOUT_DB:     {REDFLAG_DB}")
        key = _get_key()
        if key:
            print(f"API KEY:        {key[:12]}..." if len(key) > 12 else f"API KEY: {key}")
        else:
            print("API KEY: (not set — set GHOSTOUT_API_KEY env var or use login command)")

    elif args.subcommand == "login":
        if not args.key:
            print("Error: --key required (your GhostOut API key)")
            sys.exit(1)
        key_id, key_secret = args.key.split("-", 1)
        config_dir = os.path.expanduser("~/.ghostout")
        os.makedirs(config_dir, exist_ok=True)
        with open(os.path.join(config_dir, "credentials"), "w") as f:
            json.dump({"api_key": args.key}, f)
        print("[+] Credentials saved")


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="GhostOut CLI — Privacy erasure platform")
    sub = parser.add_subparsers(dest="command")

    # scan
    p = sub.add_parser("scan", help="Run a broker scan")
    p.add_argument("--email"); p.add_argument("--phone"); p.add_argument("--full-name")

    # monitor
    p = sub.add_parser("monitor", help="Manage monitored identities")
    sp = p.add_subparsers(dest="subcommand")
    sp.add_parser("list", help="List monitored identities")
    a = sp.add_parser("add", help="Add identity to monitoring")
    a.add_argument("--email"); a.add_argument("--phone")
    r = sp.add_parser("remove", help="Remove identity from monitoring")
    r.add_argument("--identity-hash")

    # removal
    p = sub.add_parser("removal", help="Manage removal requests")
    sp = p.add_subparsers(dest="subcommand")
    sp.add_parser("generate", help="Generate removal requests for a campaign")
    sp.add_parser("status", help="Check removal campaign status")
    g = sp.add_parser("generate"); g.add_argument("--campaign-id")
    s = sp.add_parser("status"); s.add_argument("--removal-campaign-id")
    sb = sp.add_parser("submit", help="Mark removal request submitted")
    sb.add_argument("--removal-campaign-id"); sb.add_argument("--request-id")

    # alerts
    p = sub.add_parser("alerts", help="Manage alerts")
    sp = p.add_subparsers(dest="subcommand")
    sp.add_parser("list", help="List alerts")
    sp.add_parser("resolve", help="Resolve an alert")
    l = sp.add_parser("list"); l.add_argument("--unresolved", action="store_true")
    r = sp.add_parser("resolve"); r.add_argument("--alert-id", type=int)

    # dashboard
    sub.add_parser("dashboard", help="Show dashboard summary")

    # brokers
    p = sub.add_parser("brokers", help="List broker registry")
    p.add_argument("--category")

    # report
    p = sub.add_parser("report", help="Generate HTML report")
    p.add_argument("--output", default="ghostout-report.html")

    # config
    p = sub.add_parser("config", help="Show or set configuration")
    sp = p.add_subparsers(dest="subcommand")
    sp.add_parser("show", help="Show current configuration")
    c = sp.add_parser("login", help="Save API key")
    c.add_argument("--key", required=True)

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    commands = {
        "scan": cmd_scan, "monitor": cmd_monitor, "removal": cmd_removal,
        "alerts": cmd_alerts, "dashboard": cmd_dashboard,
        "brokers": cmd_brokers, "report": cmd_report, "config": cmd_config,
    }
    commands[args.command](args)


if __name__ == "__main__":
    main()

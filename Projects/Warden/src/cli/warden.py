#!/usr/bin/env python3
"""Warden CLI — command-line interface for controlling the IDS."""
import sys, argparse, os, time, json
from pathlib import Path


def main():
    parser = argparse.ArgumentParser(description="Warden IDS CLI", prog="warden")
    sub = parser.add_subparsers(dest="cmd")

    # warden status
    sub.add_parser("status", help="Show IDS status")

    # warden rules list
    rules_sp = sub.add_parser("rules", help="Manage rules")
    rules_sp.add_argument("--list", action="store_true")
    rules_sp.add_argument("--stats", action="store_true")
    rules_sp.add_argument("--export", metavar="FILE")
    rules_sp.add_argument("--import", dest="import_file", metavar="FILE")

    # warden alerts
    alerts_sp = sub.add_parser("alerts", help="View alerts")
    alerts_sp.add_argument("--severity", choices=["critical", "high", "medium", "low", "info"])
    alerts_sp.add_argument("--limit", type=int, default=20)
    alerts_sp.add_argument("--json", action="store_true")

    # warden connections
    conn_sp = sub.add_parser("connections", help="View connections")
    conn_sp.add_argument("--top", action="store_true")
    conn_sp.add_argument("--limit", type=int, default=20)

    # warden db
    db_sp = sub.add_parser("db", help="Database operations")
    db_sp.add_argument("--purge", action="store_true", help="Purge old events")
    db_sp.add_argument("--vacuum", action="store_true", help="Vacuum database")
    db_sp.add_argument("--stats", action="store_true", help="Show DB stats")

    # warden run -- collect once and exit
    run_sp = sub.add_parser("run", help="Run detection once (no server)")
    run_sp.add_argument("--duration", type=int, default=60)

    args = parser.parse_args()

    if not args.cmd:
        parser.print_help()
        return 0

    match args.cmd:
        case "status":
            _status()
        case "rules":
            _rules(args)
        case "alerts":
            _alerts(args)
        case "connections":
            _connections(args)
        case "db":
            _db(args)
        case "run":
            _run(args)
    return 0


def _api_key() -> str:
    key = os.environ.get("WARDEN_API_KEY", "")
    if not key:
        print("ERROR: WARDEN_API_KEY not set", file=sys.stderr)
        sys.exit(1)
    return key


def _status():
    import requests
    url = os.environ.get("WARDEN_API_URL", "http://localhost:8071")
    try:
        r = requests.get(f"{url}/health", timeout=3)
        data = r.json()
        print(f"Warden IDS: {data['status']}")
        print(f"  Version: {data.get('version', 'unknown')}")
        print(f"  Rules: {data['rules']}")
        print(f"  Connections: {data['connections']}")
        print(f"  Alerts (total/open): {data['alerts_total']}/{data['alerts_open']}")
        print(f"  Uptime: {data.get('uptime_seconds', 0):.0f}s")
    except Exception as e:
        print(f"ERROR: Cannot reach Warden at {url}: {e}", file=sys.stderr)
        sys.exit(1)


def _rules(args):
    from rules.warden.manager import RuleManager
    from rules.warden.rules import WARDEN_RULES
    rm = RuleManager()
    if args.list:
        print(f"{'ID':<12} {'Name':<40} {'Severity':<10} {'Category':<20}")
        print("-" * 84)
        for r in rm.list_all():
            print(f"{r.id:<12} {r.name:<40} {r.severity:<10} {r.category:<20}")
    elif args.stats:
        s = rm.stats()
        print(f"Total rules: {s['total']}")
        print(f"By severity: {s['by_severity']}")
        print(f"By category: {s['by_category']}")
    elif args.export:
        rm.export_json(args.export)
        print(f"Exported {len(rm.list_all())} rules to {args.export}")
    elif args.import_file:
        count = rm.import_json(args.import_file)
        print(f"Imported {count} rules from {args.import_file}")


def _alerts(args):
    import requests
    url = os.environ.get("WARDEN_API_URL", "http://localhost:8071")
    key = _api_key()
    params = {"limit": args.limit}
    if args.severity:
        params["severity"] = args.severity
    r = requests.get(f"{url}/alerts", params=params, headers={"x-api-key": key}, timeout=5)
    data = r.json()
    for a in data["alerts"]:
        ts = a["timestamp"][:19]
        print(f"[{a['severity'].upper():<8}] {ts} {a['rule_id']}: {a['message']}")
    print(f"\nTotal: {data['total']} alerts")


def _connections(args):
    import requests
    url = os.environ.get("WARDEN_API_URL", "http://localhost:8071")
    key = _api_key()
    endpoint = "/connections/top" if args.top else "/connections"
    r = requests.get(f"{url}{endpoint}", headers={"x-api-key": key}, timeout=5)
    data = r.json()
    print(f"{'Src IP':<16} {'Dst IP':<16} {'Port':<6} {'Conns':<6} {'Bytes':<12}")
    print("-" * 60)
    for c in data["connections"]:
        print(f"{c['src_ip']:<16} {c['dst_ip']:<16} {c['dst_port']:<6} {c['total_connections']:<6} {c['bytes_sent'] + c['bytes_recv']:<12}")


def _db(args):
    from data import WardenDB
    db = WardenDB()
    if args.stats:
        s = db.alert_stats()
        print(f"Total alerts: {s['total']}, Open: {s['open']}")
        print(f"By severity: {s['by_severity']}")
        print(f"By rule: {s['by_rule']}")
    elif args.purge:
        n = db.purge_old_events()
        print(f"Purged {n} old events")
    elif args.vacuum:
        db.vacuum()
        print("Database vacuumed")


def _run(args):
    from ebpf.probe import create_probe
    from detection.engine import DetectionEngine
    probe = create_probe()
    engine = DetectionEngine()
    probe.attach(engine.on_network_event)
    probe.start()
    print(f"[Warden] Running detection for {args.duration}s with {len(engine.rules)} rules...")
    time.sleep(args.duration)
    probe.stop()
    alerts = engine.get_alerts(limit=50)
    print(f"\nAlerts generated: {len(alerts)}")
    for a in alerts:
        print(f"  [{a['severity']}] {a['rule_id']}: {a['message']}")


if __name__ == "__main__":
    sys.exit(main())

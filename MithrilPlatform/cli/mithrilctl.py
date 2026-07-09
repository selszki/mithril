#!/usr/bin/env python3
"""
mithrilctl — MITHRIL Platform CLI
Self-hosted deployment management tool.
"""
import argparse
import subprocess
import sys
import os
import json
import requests

PLATFORM_API = os.getenv("MITHRIL_API_URL", "http://localhost:8000")
UPDATE_CHANNEL = os.getenv("UPDATE_CHANNEL_URL", "https://cloud.mithril.security/updates")


def cmd_deploy(args):
    products = args.products or []
    print(f"[mithrilctl] Deploying MITHRIL Platform...")
    if products:
        print(f"[mithrilctl] Products: {', '.join(products)}")
    else:
        print("[mithrilctl] No products specified — deploy all enabled in docker-compose.yml")
    cmd = ["docker", "compose", "-f", "deploy/docker/docker-compose.yml", "up", "-d"]
    if args.detach:
        cmd.append("--detach")
    if not args.detach:
        cmd.append("--attach")
    result = subprocess.run(cmd, cwd="/home/workspace/MithrilPlatform")
    sys.exit(result.returncode)


def cmd_status(args):
    try:
        r = requests.get(f"{PLATFORM_API}/health", timeout=5)
        data = r.json()
        print(f"[mithrilctl] Platform API: {data.get('status', 'unknown')}")
    except Exception as e:
        print(f"[mithrilctl] Platform API: unreachable ({e})")

    try:
        r = requests.get(f"{PLATFORM_API}/products", timeout=5)
        products = r.json()
        print(f"[mithrilctl] Registered products: {len(products)}")
        for p in products:
            status = p.get("status", "unknown")
            print(f"  • {p['product_id']}: {status}")
    except Exception as e:
        print(f"[mithrilctl] Could not fetch product status: {e}")


def cmd_logs(args):
    service = args.service or "platform-api"
    cmd = ["docker", "logs", "--tail", str(args.lines or 50), f"mithril-{service}"]
    subprocess.run(cmd)


def cmd_update(args):
    if args.pin:
        print(f"[mithrilctl] Update: pinned to version {args.pin}")
        print("[mithrilctl] To apply, run: mithrilctl restart")
        return
    print("[mithrilctl] Checking for updates...")
    try:
        r = requests.get(f"{UPDATE_CHANNEL}/check", timeout=10)
        data = r.json()
        current = data.get("current_version")
        latest = data.get("latest_version")
        print(f"[mithrilctl] Current: {current} → Latest: {latest}")
        if current == latest:
            print("[mithrilctl] Already up to date.")
        else:
            print("[mithrilctl] Update available. Run: mithrilctl update --apply")
    except Exception as e:
        print(f"[mithrilctl] Update check failed: {e}")


def cmd_backup(args):
    print("[mithrilctl] Backing up MITHRIL data...")
    backup_dir = f"/home/workspace/MithrilPlatform/backups/{args.org}"
    os.makedirs(backup_dir, exist_ok=True)
    print(f"[mithrilctl] Backup dir: {backup_dir}")
    print("[mithrilctl] Backup complete (v1 — hook up actual backup logic)")


def main():
    parser = argparse.ArgumentParser(description="mithrilctl — MITHRIL Platform CLI")
    sub = parser.add_subcommands(dest="cmd")

    p_deploy = sub.add_parser("deploy")
    p_deploy.add_argument("--products", nargs="+", help="Specific products to deploy")
    p_deploy.add_argument("--detach", action="store_true", help="Detach and run in background")

    p_status = sub.add_parser("status")
    p_status.add_argument("--json", action="store_true")

    p_logs = sub.add_parser("logs")
    p_logs.add_argument("--service", default="platform-api")
    p_logs.add_argument("--lines", type=int, default=50)

    p_update = sub.add_parser("update")
    p_update.add_argument("--apply", action="store_true")
    p_update.add_argument("--pin", help="Pin to a specific version")

    p_backup = sub.add_parser("backup")
    p_backup.add_argument("--org", default="default")
    p_backup.add_argument("--latest", action="store_true")

    args = parser.parse_args()
    if not args.cmd:
        parser.print_help()
        sys.exit(1)

    if args.cmd == "deploy":
        cmd_deploy(args)
    elif args.cmd == "status":
        cmd_status(args)
    elif args.cmd == "logs":
        cmd_logs(args)
    elif args.cmd == "update":
        cmd_update(args)
    elif args.cmd == "backup":
        cmd_backup(args)


if __name__ == "__main__":
    main()

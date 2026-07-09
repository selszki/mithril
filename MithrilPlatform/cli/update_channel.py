"""
MITHRIL Update Channel CLI
Self-hosted update management: check, download, apply, pin, rollback.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
from pathlib import Path
from datetime import datetime

VERSION = "1.0.0"
UPDATE_DIR = Path(os.getenv("MITHRIL_UPDATE_DIR", "/var/lib/mithril/updates"))
PRODUCTS_DIR = Path(os.getenv("MITHRIL_PRODUCTS_DIR", "/var/lib/mithril/products"))
CONFIG_DIR = Path(os.getenv("HOME", ".")) / ".mithril"
PINNED_VERSIONS_FILE = CONFIG_DIR / "pinned_versions.json"


def load_pinned() -> dict:
    if not PINNED_VERSIONS_FILE.exists():
        return {}
    return json.loads(PINNED_VERSIONS_FILE.read_text())


def save_pinned(pinned: dict) -> None:
    CONFIG_DIR.mkdir(parents=True, exist_ok=True)
    PINNED_VERSIONS_FILE.write_text(json.dumps(pinned, indent=2))


def get_update_channel_url() -> str:
    return os.getenv("MITHRIL_UPDATE_CHANNEL", "http://localhost:9090")


def cmd_check(args) -> int:
    """Check for available updates."""
    import httpx

    pinned = load_pinned()
    client = httpx.Client(timeout=10)

    products = ["redflag", "ghostout", "codehunter", "argus", "threatscan",
               "sentinel", "stealthroute", "ciphergate", "passkeyvault", "warden"]

    print(f"Checking {len(products)} products against {get_update_channel_url()}...")
    print()

    for product_id in products:
        # Get current version (from installed products)
        installed = PRODUCTS_DIR / product_id / "VERSION"
        current_version = installed.read_text().strip() if installed.exists() else "unknown"

        # Get latest
        try:
            resp = client.get(f"{get_update_channel_url()}/versions/{product_id}/latest")
            if resp.status_code == 404:
                print(f"  {product_id:15} — not registered with update channel")
                continue
            latest = resp.json()
        except Exception as e:
            print(f"  {product_id:15} — update channel unreachable: {e}")
            continue

        # Check
        pinned_ver = pinned.get(product_id)
        effective_version = pinned_ver or latest["version"]
        update_available = latest["version"] != current_version and not pinned_ver

        status = "UPDATE" if update_available else ("PINNED" if pinned_ver else "OK")
        print(f"  {product_id:15}  installed={current_version:10}  latest={latest['version']:10}  [{status}]")

        if update_available:
            print(f"                    changelog: {latest['changelog'][:80]}...")

    client.close()
    return 0


def cmd_apply(args) -> int:
    """Apply update for a product."""
    import httpx

    pinned = load_pinned()
    product_id = args.product
    current_pinned = pinned.get(product_id)

    if current_pinned:
        print(f"Product {product_id} is pinned to v{current_pinned}. Use --unpin to remove pin first.")
        if not args.force:
            return 1

    target_version = args.version  # None = latest

    # Get version info
    client = httpx.Client(timeout=30)
    try:
        if target_version:
            resp = client.get(f"{get_update_channel_url()}/versions/{product_id}/{target_version}")
            if resp.status_code == 404:
                print(f"Version {target_version} not found for {product_id}")
                return 1
            version_info = resp.json()
        else:
            resp = client.get(f"{get_update_channel_url()}/versions/{product_id}/latest")
            if resp.status_code == 404:
                print(f"Product {product_id} not found on update channel")
                return 1
            version_info = resp.json()
    finally:
        client.close()

    version = version_info["version"]
    print(f"Applying {product_id}@{version}...")

    # Download artifact
    url = f"{get_update_channel_url()}/updates/{product_id}/{version}/{product_id}-{version}.tar.gz"
    tmpdir = tempfile.mkdtemp()
    artifact_path = Path(tmpdir) / f"{product_id}-{version}.tar.gz"

    print(f"  Downloading {url}...")
    subprocess.run(["curl", "-fsSL", "-o", str(artifact_path), url], check=True)

    # Verify SHA256
    sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()
    if sha256 != version_info["sha256"]:
        print(f"  SHA256 mismatch! Expected {version_info['sha256']}, got {sha256}")
        return 1
    print(f"  SHA256 verified: {sha256[:16]}...")

    # Backup current
    product_dir = PRODUCTS_DIR / product_id
    backup_dir = PRODUCTS_DIR / ".backup" / f"{product_id}-{datetime.now().strftime('%Y%m%d%H%M%S')}"
    if product_dir.exists():
        print(f"  Backing up current installation to {backup_dir}...")
        shutil.copytree(product_dir, backup_dir)

    # Extract
    print(f"  Extracting to {product_dir}...")
    if product_dir.exists():
        shutil.rmtree(product_dir)
    product_dir.mkdir(parents=True)
    with tarfile.open(artifact_path) as tf:
        tf.extractall(product_dir)

    print(f"  {product_id}@{version} applied successfully")
    return 0


def cmd_pin(args) -> int:
    """Pin a product to a specific version."""
    pinned = load_pinned()
    if args.version:
        pinned[args.product] = args.version
        print(f"Pinned {args.product} to v{args.version}")
    else:
        if args.product in pinned:
            del pinned[args.product]
            print(f"Unpinned {args.product} (will use latest)")
        else:
            print(f"{args.product} is not pinned")
    save_pinned(pinned)
    return 0


def cmd_rollback(args) -> int:
    """Rollback to previous version."""
    backup_root = PRODUCTS_DIR / ".backup"
    if not backup_root.exists():
        print("No backups found")
        return 1

    product_backups = sorted(
        [p for p in backup_root.iterdir() if p.name.startswith(args.product + "-")],
        key=lambda p: p.name,
        reverse=True,
    )

    if not product_backups:
        print(f"No backups found for {args.product}")
        return 1

    backup = product_backups[0]
    product_dir = PRODUCTS_DIR / args.product

    print(f"Rolling back {args.product} from backup: {backup.name}")
    if product_dir.exists():
        shutil.rmtree(product_dir)
    shutil.copytree(backup, product_dir)
    print(f"Rolled back to: {backup.name}")
    return 0


def cmd_admin_register(args) -> int:
    """Register a new version with the update channel (admin only)."""
    product_id = args.product
    version = args.version
    changelog = args.changelog or "No changelog provided"

    import httpx

    artifact_path = Path(args.artifact)
    if not artifact_path.exists():
        print(f"Artifact not found: {artifact_path}")
        return 1

    sha256 = hashlib.sha256(artifact_path.read_bytes()).hexdigest()

    # Upload to update dir
    version_dir = UPDATE_DIR / product_id / version
    version_dir.mkdir(parents=True, exist_ok=True)
    dest = version_dir / f"{product_id}-{version}.tar.gz"
    shutil.copy(artifact_path, dest)
    changelog_path = version_dir / "CHANGELOG.md"
    changelog_path.write_text(changelog)

    print(f"Registered {product_id}@{version} (sha256={sha256[:16]}...)")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="mithrilctl update", description="MITHRIL Update Channel CLI")
    sub = parser.add_subparsers(dest="cmd")

    # check
    sub.add_parser("check", help="Check for available updates").add_argument("-f", "--force", action="store_true")

    # apply
    apply_p = sub.add_parser("apply", help="Apply an update")
    apply_p.add_argument("product", help="Product ID (e.g. redflag)")
    apply_p.add_argument("version", nargs="?", help="Version to install (default: latest)")
    apply_p.add_argument("--force", action="store_true", help="Override pin")

    # pin
    pin_p = sub.add_parser("pin", help="Pin/unpin a product to a version")
    pin_p.add_argument("product", help="Product ID")
    pin_p.add_argument("version", nargs="?", help="Version to pin (omit to unpin)")

    # rollback
    rb_p = sub.add_parser("rollback", help="Rollback to previous version")
    rb_p.add_argument("product", help="Product ID")

    # admin register
    reg_p = sub.add_parser("register", help="[Admin] Register a new version with update channel")
    reg_p.add_argument("product", help="Product ID")
    reg_p.add_argument("version", help="Version (semver)")
    reg_p.add_argument("artifact", help="Path to .tar.gz artifact")
    reg_p.add_argument("--changelog", help="Changelog text")

    args = parser.parse_args()

    if args.cmd == "check":
        return cmd_check(args)
    elif args.cmd == "apply":
        return cmd_apply(args)
    elif args.cmd == "pin":
        return cmd_pin(args)
    elif args.cmd == "rollback":
        return cmd_rollback(args)
    elif args.cmd == "register":
        return cmd_admin_register(args)
    else:
        parser.print_help()
        return 0


if __name__ == "__main__":
    sys.exit(main())
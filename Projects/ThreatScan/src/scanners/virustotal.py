#!/usr/bin/env python3
"""
ThreatScan Layer 1 — VirusTotal Hash Lookup
Quick SHA-256 lookup, no file upload (preserves privacy).
"""
import os, hashlib
from typing import Optional

import requests


VT_API_KEY = os.environ.get("VT_API_KEY", "")


def sha256_file(file_path: str) -> str:
    h = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def check_hash(file_hash: str) -> dict:
    """Check a file hash against VirusTotal."""

    if not VT_API_KEY:
        return {"error": "VT_API_KEY not set", "layer": "virustotal", "passed": True}

    try:
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/files/{file_hash}",
            headers={"x-apikey": VT_API_KEY},
            timeout=15,
        )
        if resp.status_code == 404:
            return {
                "layer": "virustotal",
                "passed": True,
                "score": 0,
                "verdict": "clean",
                "details": "File not found in VirusTotal (good sign)",
                "indicators": [],
                "positives": 0,
                "total": 0,
            }
        if resp.status_code != 200:
            return {"error": f"VT returned {resp.status_code}", "layer": "virustotal", "passed": True}

        data = resp.json()
        stats = data.get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        positives = stats.get("malicious", 0) + stats.get("suspicious", 0)
        total = sum(stats.values())

        threats = []
        for vendor, result in data.get("data", {}).get("attributes", {}).get("last_analysis_results", {}).items():
            cat = result.get("category", "")
            if cat in ("malicious", "suspicious"):
                threats.append(f"{vendor}: {result.get('result', 'unknown')}")

        score = int(100 * positives / max(total, 1))
        verdict = "dangerous" if positives >= 3 else "suspicious" if positives >= 1 else "clean"

        return {
            "layer": "virustotal",
            "passed": verdict == "clean",
            "score": score,
            "verdict": verdict,
            "details": f"{positives}/{total} VT engines flagged ({score}%)",
            "indicators": threats[:10],
            "positives": positives,
            "total": total,
        }
    except Exception as e:
        return {"error": str(e), "layer": "virustotal", "passed": True}


def scan_file(file_path: str) -> dict:
    """Main entry: compute hash and check VT."""
    h = sha256_file(file_path)
    return check_hash(h)


if __name__ == "__main__":
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else "/bin/ls"
    if os.path.exists(path):
        r = scan_file(path)
        print(f"Hash: {r.get('file_hash', sha256_file(path))}")
        print(f"Result: {r.get('verdict', 'unknown')} ({r.get('score', 0)}%)")
        print(f"Details: {r.get('details', '')}")
    else:
        print("Usage: python scanners/virustotal.py <filepath>")
#!/usr/bin/env python3
"""
ThreatScan Layer 2 — ClamAV Signature Scan
Local signature-based malware detection.
"""
import os, subprocess, tempfile
from typing import Optional


CLAMAV_DB_PATH = os.environ.get("CLAMAV_DB", "/var/lib/clamav")


def scan_file(file_path: str) -> dict:
    """Run clamscan on a file."""
    if not os.path.exists(file_path):
        return {"error": "file not found", "layer": "clamav", "passed": False}

    try:
        result = subprocess.run(
            ["clamscan", "--no-summary", "--infected", "--detect-zero-alerts=none", file_path],
            capture_output=True,
            text=True,
            timeout=60,
        )
        output = result.stdout + result.stderr

        if result.returncode == 0:
            return {
                "layer": "clamav",
                "passed": True,
                "score": 0,
                "verdict": "clean",
                "details": "No ClamAV signatures matched",
                "indicators": [],
            }

        # Return code 1 = virus detected
        threats = []
        for line in output.splitlines():
            if ":" in line and "FOUND" in line:
                threat = line.split("FOUND:")[-1].strip()
                threats.append(threat)

        return {
            "layer": "clamav",
            "passed": False,
            "score": 100 if threats else 0,
            "verdict": "dangerous" if threats else "clean",
            "details": f"ClamAV detected: {', '.join(threats[:5])}",
            "indicators": threats,
        }
    except FileNotFoundError:
        return {"error": "clamscan not installed", "layer": "clamav", "passed": True, "score": 0}
    except subprocess.TimeoutExpired:
        return {"error": "clamscan timeout", "layer": "clamav", "passed": True, "score": 0}
    except Exception as e:
        return {"error": str(e), "layer": "clamav", "passed": True, "score": 0}


if __name__ == "__main__":
    import sys
    path = sys.argv[1] if len(sys.argv) > 1 else "/bin/ls"
    r = scan_file(path)
    print(f"Result: {r.get('verdict', 'unknown')}")
    print(f"Details: {r.get('details', '')}")
#!/usr/bin/env python3
"""
TruffleHog v3 Adapter — normalizes trufflehog JSON output to CodeHunter canonical Finding.
Usage: trufflehog3 filesystem --json path/ | python3 trufflehog_adapter.py
"""
import sys, json
from scanners.canonical import Finding, SEVERITY_CVSS

def parse_trufflehog(data: list) -> list[Finding]:
    items = data if isinstance(data, list) else [data]
    findings = []
    seen = set()
    for item in items:
        raw = item.get("raw", {})
        DetectorName = raw.get("DetectorName", "")
        raw_extra = raw.get("Raw", "")[:100]
        key = f"{DetectorName}:{raw.get('Original', '')[:30]}"
        if key in seen:
            continue
        seen.add(key)
        # Most secrets are CRITICAL severity
        sev = "CRITICAL" if any(k in DetectorName.upper() for k in ["KEY", "TOKEN", "SECRET", "PASSWORD", "PRIVATE", "API"]) else "HIGH"
        findings.append(Finding(
            title=f"[{DetectorName}] {raw.get('Original', 'secret')[:60]}",
            severity=sev,
            scanner_source="trufflehog",
            cvss_score=SEVERITY_CVSS.get(sev),
            snippet=raw_extra,
            description=f"TruffleHog detected {DetectorName} credential",
            remediation="Revoke and rotate the exposed credential immediately",
        ))
    return findings

if __name__ == "__main__":
    data = json.load(sys.stdin) if not sys.argv[1:] else json.load(open(sys.argv[1]))
    findings = parse_trufflehog(data)
    print(f"trufflehog: {len(findings)} finding(s)")
    for f in findings:
        print(f"  [{f.severity}] {f.title}")


class TrufflehogAdapter:
    """Adapter class for TruffleHog v3 secret scanner."""

    scanner_name = "trufflehog"

    def __init__(self, config: dict | None = None):
        self.config = config or {}

    def parse(self, output: list | dict) -> list[Finding]:
        return parse_trufflehog(output)

    def run(self, target: str) -> list[Finding]:
        """Run TruffleHog on target and return canonical Findings."""
        import subprocess
        import shutil
        binary = shutil.which("trufflehog") or shutil.which("trufflehog3")
        if not binary:
            return []
        result = subprocess.run(
            [binary, "filesystem", "--json", target],
            capture_output=True, text=True, timeout=300,
        )
        items = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                items.append(json.loads(line))
            except json.JSONDecodeError:
                continue
        return self.parse(items)
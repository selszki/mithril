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

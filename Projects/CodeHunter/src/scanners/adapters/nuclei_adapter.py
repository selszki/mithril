#!/usr/bin/env python3
"""
Nuclei Adapter — normalizes Nuclei JSON output (with matched_at/target) to CodeHunter canonical Finding.
Usage: nuclei -json-export results.json ... && python3 nuclei_adapter.py results.json
"""
import sys, json
from scanners.canonical import Finding, SEVERITY_CVSS

NUCLEI_SEVERITY_MAP = {
    "critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM", "low": "LOW", "info": "INFO"
}

def parse_nuclei(data: list) -> list[Finding]:
    """Parse Nuclei JSON array or newline-delimited JSON."""
    items = data if isinstance(data, list) else []
    findings = []
    seen = set()
    for item in items:
        rid = item.get("matched-at", "") or item.get("template-id", "")
        sev_raw = item.get("info", {}).get("severity", "info").lower()
        sev = NUCLEI_SEVERITY_MAP.get(sev_raw, "INFO")
        info = item.get("info", {})
        tags = info.get("classification", {}).get("cwe-id", [])
        cwe_ids = info.get("cwe-id", [])
        cwe = cwe_ids[0] if cwe_ids else None
        key = f"{rid}:{item.get('matched-at','')}"
        if key in seen:
            continue
        seen.add(key)
        findings.append(Finding(
            title=f"[{rid}] {info.get('name', 'Nuclei template match')}",
            severity=sev,
            scanner_source="nuclei",
            cwe_id=cwe,
            cvss_score=SEVERITY_CVSS.get(sev),
            file_path=item.get("matched-at", ""),
            snippet=info.get("description", "")[:300],
            description=info.get("description", ""),
            remediation=info.get("solution", ""),
        ))
    return findings

if __name__ == "__main__":
    if len(sys.argv) > 1:
        data = json.load(open(sys.argv[1]))
    else:
        data = [json.loads(l) for l in sys.stdin if l.strip()]
    findings = parse_nuclei(data)
    print(f"nuclei: {len(findings)} finding(s)")
    for f in findings:
        print(f"  [{f.severity}] {f.title}")

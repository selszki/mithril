#!/usr/bin/env python3
"""
Grype Adapter — normalizes Grype JSON output to CodeHunter canonical Finding.
Usage: grype json -o json target/... | python3 grype_adapter.py
"""
import sys, json
from scanners.canonical import Finding, SEVERITY_CVSS

GRYPE_SEVERITY_MAP = {
    "Critical": "CRITICAL", "High": "HIGH", "Medium": "MEDIUM", "Low": "LOW", "Negligible": "LOW", "Unknown": "INFO"
}

def parse_grype(data: dict) -> list[Finding]:
    matches = data.get("matches", []) if isinstance(data, dict) else data
    findings = []
    seen = set()
    for m in matches:
        vuln = m.get("vulnerability", {})
        vid = vuln.get("id", "")
        if vid in seen:
            continue
        seen.add(vid)
        sev_raw = vuln.get("severity", "Unknown")
        sev = GRYPE_SEVERITY_MAP.get(sev_raw, "INFO")
        pkg = m.get("artifact", {})
        fix = m.get("fixed", {})
        findings.append(Finding(
            title=f"[{vid}] {pkg.get('name', 'package')}@{pkg.get('version', '')}",
            severity=sev,
            scanner_source="grype",
            cve_id=vid if vid.startswith("CVE-") else None,
            cvss_score=SEVERITY_CVSS.get(sev),
            snippet=f"{pkg.get('type', '')} package in {pkg.get('locations', [{}])[0].get('path', 'unknown')}",
            description=vuln.get("description", ""),
            remediation=f"Upgrade to {fix.get('version', ' patched version')}" if fix else "No fix available",
        ))
    return findings

if __name__ == "__main__":
    data = json.load(sys.stdin) if not sys.argv[1:] else json.load(open(sys.argv[1]))
    findings = parse_grype(data)
    print(f"grype: {len(findings)} finding(s)")
    for f in findings:
        print(f"  [{f.severity}] {f.title}")


class GrypeAdapter:
    """Adapter class for Anchore Grype SBOM/vulnerability scanner."""

    scanner_name = "grype"

    def __init__(self, config: dict | None = None):
        self.config = config or {}

    def parse(self, output: dict) -> list[Finding]:
        return parse_grype(output)

    def run(self, target: str) -> list[Finding]:
        """Run Grype on target and return canonical Findings."""
        import subprocess
        import shutil
        if not shutil.which("grype"):
            return []
        result = subprocess.run(
            ["grype", f"dir:{target}", "-o", "json"],
            capture_output=True, text=True, timeout=600,
        )
        try:
            data = json.loads(result.stdout) if result.stdout else {"matches": []}
        except json.JSONDecodeError:
            data = {"matches": []}
        return self.parse(data)
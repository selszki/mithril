#!/usr/bin/env python3
"""
Trivy Adapter — normalizes Trivy JSON output to CodeHunter canonical Finding schema.
Usage: cat trivy_output.json | python3 -m scanners.adapters.trivy_adapter
"""

import sys
import json
from scanners.canonical import Finding, Severity

TRIVY_SEVERITY_MAP = {
    "CRITICAL": "CRITICAL",
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "UNKNOWN": "INFO",
}


def parse_trivy(output: dict) -> list[Finding]:
    """Convert Trivy SARIF or JSON output to list of canonical Findings."""
    # Handle both SARIF format and native Trivy JSON
    results = output.get("Results", []) if isinstance(output, dict) else output
    if not isinstance(results, list):
        results = output.get("results", [])

    findings = []
    for r in results:
        target = r.get("Target", "")
        class_name = r.get("Class", "")
        sev: Severity = TRIVY_SEVERITY_MAP.get(r.get("Severity", "MEDIUM"), "MEDIUM")
        
        vulns = r.get("Vulnerabilities", []) or r.get("Secrets", []) or []
        for v in vulns:
            if isinstance(v, dict):
                cve_id = v.get("ID") or v.get("CVEID") or v.get("VulnerabilityID", "")
                
                finding = Finding(
                    title=f"[Trivy] {cve_id or v.get('Type', 'Unknown')}",
                    severity=sev,
                    scanner_source="trivy",
                    raw_output=v,
                    cve_id=cve_id or None,
                    cwe_id=v.get("CWE", {}).get("CWE-") or v.get("CweId"),
                    language=infer_language(target),
                    file_path=target,
                    description=v.get("Description"),
                    impact=v.get("InstalledVersion", ""),
                    remediation=v.get("FixedVersion", ""),
                )
                findings.append(finding)
            elif isinstance(v, str):
                # Plain string vulnerability ID
                findings.append(Finding(
                    title=f"[Trivy] {v}",
                    severity=sev,
                    scanner_source="trivy",
                    language=infer_language(target),
                    file_path=target,
                ))

        # Secrets found
        secrets = r.get("Secrets", [])
        for s in (secrets or []):
            if isinstance(s, dict):
                findings.append(Finding(
                    title=f"[Trivy Secret] {s.get('RuleID', s.get('Type', 'secret'))}",
                    severity=TRIVY_SEVERITY_MAP.get(s.get("Severity", "HIGH"), "HIGH"),
                    scanner_source="trivy",
                    raw_output=s,
                    file_path=target,
                    line_start=s.get("Line"),
                    line_end=s.get("EndLine"),
                    snippet=s.get("Match"),
                    description=s.get("Title", ""),
                    remediation=s.get("Suggestion", ""),
                ))

    return findings


def infer_language(target: str) -> str | None:
    import os.path
    _, ext = os.path.splitext(target)
    ext_map = {
        ".js": "javascript", ".ts": "typescript", ".py": "python",
        ".java": "java", ".go": "go", ".rb": "ruby", ".rs": "rust",
        ".php": "php", ".cs": "csharp", ".c": "c", ".cpp": "cpp",
        ".yaml": "yaml", ".yml": "yaml", ".json": "json", ".tf": "terraform",
    }
    return ext_map.get(ext.lower())


if __name__ == "__main__":
    input_data = json.load(sys.stdin)
    findings = parse_trivy(input_data)
    print(json.dumps([f.to_dict() for f in findings], indent=2, default=str))

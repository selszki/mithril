#!/usr/bin/env python3
"""
Gosec Adapter — normalizes gosec JSON output to CodeHunter canonical Finding.
Usage: python3 gosec_adapter.py < gosec_output.json
"""
import sys, json
from scanners.canonical import Finding, SEVERITY_CVSS

# Gosec issue ID → CWE mapping
GOSEC_CWE_MAP = {
    "G101": "CWE-798", "G102": "CWE-200", "G103": "CWE-703", "G104": "CWE-710",
    "G106": "CWE-306", "G107": "CWE-400", "G108": "CWE-248", "G109": "CWE-特种",
    "G110": "CWE-400", "G111": "CWE-特种", "G112": "CWE-835", "G113": "CWE-250",
    "G114": "CWE-77", "G115": "CWE-特种", "G201": "CWE-89", "G202": "CWE-311",
    "G203": "CWE-79", "G204": "CWE-264", "G205": "CWE-78", "G206": "CWE-295",
    "G207": "CWE-209", "G208": "CWE-862", "G209": "CWE-209", "G210": "CWE-311",
    "G211": "CWE-669", "G212": "CWE-77", "G301": "CWE-502", "G302": "CWE-295",
    "G303": "CWE-347", "G304": "CWE-502", "G305": "CWE-770", "G306": "CWE-835",
    "G307": "CWE-特种", "G401": "CWE-327", "G402": "CWE-295", "G403": "CWE-295",
    "G404": "CWE-400", "G405": "CWE-特种", "G406": "CWE-190", "G407": "CWE-190",
    "G408": "CWE-特种", "G409": "CWE-特种", "G501": "CWE-295", "G502": "CWE-295",
    "G503": "CWE-特种", "G504": "CWE-特种", "G505": "CWE-特种", "G506": "CWE-669",
    "G507": "CWE-特种", "G601": "CWE-22", "G602": "CWE-22", "G603": "CWE-918",
}

GOSEC_SEVERITY_MAP = {"HIGH": "HIGH", "MEDIUM": "MEDIUM", "LOW": "LOW"}
SEV_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}

def parse_gosec(data: dict) -> list[Finding]:
    issues = data.get("Issues", []) if isinstance(data, dict) else data
    findings = []
    seen = set()
    for issue in issues:
        sid = issue.get("rule_id", "")
        if sid in seen:
            continue
        seen.add(sid)
        sev = GOSEC_SEVERITY_MAP.get(issue.get("severity", "MEDIUM"), "MEDIUM")
        loc = issue.get("location", {})
        file_ref = loc.get("file", "")
        findings.append(Finding(
            title=f"[gosec-{sid}] {issue.get('details', 'Gosec finding')}",
            severity=sev,
            scanner_source="gosec",
            cwe_id=GOSEC_CWE_MAP.get(sid),
            cvss_score=SEVERITY_CVSS.get(sev),
            file_path=file_ref,
            line_start=loc.get("line"),
            snippet=issue.get("code", "")[:200],
            description=issue.get("details", ""),
        ))
    return findings

if __name__ == "__main__":
    data = json.load(sys.stdin) if not sys.argv[1:] else json.load(open(sys.argv[1]))
    findings = parse_gosec(data)
    print(f"gosec: {len(findings)} finding(s)")
    for f in findings:
        print(f"  [{f.severity}] {f.title} (CWE:{f.cwe_id})")


class GosecAdapter:
    """Adapter class for Gosec Go security scanner."""

    scanner_name = "gosec"

    def __init__(self, config: dict | None = None):
        self.config = config or {}

    def parse(self, output: dict | list) -> list[Finding]:
        return parse_gosec(output)

    def run(self, target: str) -> list[Finding]:
        """Run Gosec on target path and return canonical Findings."""
        import subprocess
        import shutil
        if not shutil.which("gosec"):
            return []
        result = subprocess.run(
            ["gosec", "-fmt=json", "-quiet", target],
            capture_output=True, text=True, timeout=300,
        )
        try:
            data = json.loads(result.stdout) if result.stdout else {"Issues": []}
        except json.JSONDecodeError:
            data = {"Issues": []}
        return self.parse(data)

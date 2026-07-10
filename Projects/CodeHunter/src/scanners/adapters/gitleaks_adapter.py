"""
Gitleaks Adapter — normalizes Gitleaks JSON output to CodeHunter canonical Finding schema.
Usage: cat gitleaks_report.json | python3 -m scanners.adapters.gitleaks_adapter
"""

import sys
import json
from scanners.canonical import Finding, Severity

GITLEAKS_SEVERITY_MAP = {
    "critical": "CRITICAL",
    "high": "HIGH",
    "medium": "MEDIUM",
    "low": "LOW",
    "info": "INFO",
}


def parse_gitleaks(output: dict | list) -> list[Finding]:
    """Convert Gitleaks JSON output to list of canonical Findings."""
    results = output if isinstance(output, list) else output.get("results", [])
    findings = []

    for r in results:
        sev_str = r.get("Severity", "medium")
        sev: Severity = GITLEAKS_SEVERITY_MAP.get(sev_str.lower(), "HIGH")

        # Map to CWE based on secret type
        rule = r.get("RuleID", "")
        cwe_map = {
            "generic-api-key": "CWE-798",
            "aws-access-key": "CWE-798",
            "aws-secret-key": "CWE-798",
            "git-config": "CWE-312",
            "private-key": "CWE-798",
            "github-token": "CWE-798",
            "gitlab-token": "CWE-798",
            "slack-token": "CWE-798",
            "jwt-token": "CWE-327",
            "sendgrid-api-key": "CWE-798",
            "twilio-api-key": "CWE-798",
            "generic-secret": "CWE-798",
            "connection-string": "CWE-798",
        }
        cwe_id = cwe_map.get(rule.lower(), "CWE-798")

        finding = Finding(
            title=f"[Gitleaks] {rule}",
            severity=sev,
            scanner_source="gitleaks",
            raw_output=r,
            cwe_id=cwe_id,
            file_path=r.get("File", ""),
            line_start=r.get("StartLine"),
            line_end=r.get("EndLine"),
            snippet=r.get("Match", ""),
            description=f"Exposed secret: {rule} in {r.get('File', 'unknown file')}",
            remediation=f"Remove or rotate the exposed {rule}. Never commit secrets to version control. Use a secrets manager.",
            confidence="HIGH",
        )
        findings.append(finding)

    return findings


if __name__ == "__main__":
    input_data = json.load(sys.stdin)
    findings = parse_gitleaks(input_data)
    print(json.dumps([f.to_dict() for f in findings], indent=2, default=str))


class GitleaksAdapter:
    """Adapter class for Gitleaks secret scanner."""

    scanner_name = "gitleaks"

    def __init__(self, config: dict | None = None):
        self.config = config or {}

    def parse(self, output: dict | list) -> list[Finding]:
        return parse_gitleaks(output)

    def run(self, target: str) -> list[Finding]:
        """Run Gitleaks on target path and return canonical Findings."""
        import subprocess
        import shutil
        if not shutil.which("gitleaks"):
            return []
        result = subprocess.run(
            ["gitleaks", "detect", "--no-git", "-f", "json", "-r", "stdout", target],
            capture_output=True, text=True, timeout=300,
        )
        try:
            data = json.loads(result.stdout) if result.stdout else []
        except json.JSONDecodeError:
            data = []
        return self.parse(data)
#!/usr/bin/env python3
"""
Bandit Adapter — normalizes Bandit JSON output to CodeHunter canonical Finding schema.
Usage: python3 -m scanners.adapters.bandit_adapter < bandit_output.json
"""

import os
import sys
import json
import shutil
from scanners.canonical import Finding, Severity, ScannerSource

BANDIT_SEVERITY_MAP = {
    "HIGH": "HIGH",
    "MEDIUM": "MEDIUM",
    "LOW": "LOW",
    "INFO": "INFO",
}


def parse_bandit(output: dict) -> list[Finding]:
    """Convert Bandit JSON output to list of canonical Findings."""
    results = output.get("results", []) if isinstance(output, dict) else output
    
    findings = []
    for r in results:
        sev: Severity = BANDIT_SEVERITY_MAP.get(r.get("severity", "MEDIUM"), "MEDIUM")
        
        # Bandit confidence
        conf = r.get("confidence", "MEDIUM")
        if isinstance(conf, str):
            conf = conf.upper()
        
        # CWE extraction from test_id or test_name
        cwe_id = None
        test_id = r.get("test_id", "")
        if isinstance(test_id, str) and test_id.startswith("B"):
            # Bandit test IDs like B105 → CWE-338 (hardcoded password)
            cwe_map = {
                "B105": "CWE-798", "B108": "CWE-489", "B110": "CWE-674",
                "B301": "CWE-94", "B302": "CWE-94", "B303": "CWE-327",
                "B304": "CWE-327", "B305": "CWE-296", "B306": "CWE-78",
                "B307": "CWE-94", "B308": "CWE-310", "B309": "CWE-297",
                "B310": "CWE-601", "B311": "CWE-327", "B312": "CWE-295",
                "B313": "CWE-95", "B314": "CWE-95", "B315": "CWE-200",
                "B316": "CWE-319", "B317": "CWE-331", "B318": "CWE-331",
                "B319": "CWE-598", "B320": "CWE-598", "B321": "CWE-295",
                "B322": "CWE-89", "B323": "CWE-778", "B324": "CWE-552",
                "B325": "CWE-732", "B326": "CWE-312", "B327": "CWE-314",
                "B328": "CWE-314", "B329": "CWE-78", "B330": "CWE-208",
                "B331": "CWE-331", "B332": "CWE-328", "B333": "CWE-327",
                "B334": "CWE-338", "B335": "CWE-190", "B336": "CWE-601",
                "B337": "CWE-78", "B338": "CWE-327", "B339": "CWE-400",
                "B340": "CWE-502", "B341": "CWE-250", "B342": "CWE-863",
                "B343": "CWE-918", "B344": "CWE-400", "B345": "CWE-369",
                "B346": "CWE-190", "B347": "CWE-190", "B348": "CWE-190", "B349": "CWE-89",
                "B350": "CWE-481", "B351": "CWE-489", "B352": "CWE-601",
                "B353": "CWE-353", "B354": "CWE-287", "B355": "CWE-770",
                "B356": "CWE-328", "B357": "CWE-269", "B358": "CWE-434",
                "B359": "CWE-732", "B360": "CWE-778", "B361": "CWE-250",
                "B362": "CWE-429", "B363": "CWE-377", "B364": "CWE-20",
                "B365": "CWE-20", "B366": "CWE-1031", "B367": "CWE-1004",
                "B368": "CWE-284", "B369": "CWE-284", "B370": "CWE-284",
                "B371": "CWE-778", "B372": "CWE-497", "B373": "CWE-502",
                "B374": "CWE-287", "B375": "CWE-601", "B376": "CWE-601",
                "B377": "CWE-601", "B378": "CWE-601", "B379": "CWE-601",
                "B380": "CWE-284", "B381": "CWE-269", "B382": "CWE-601",
                "B401": "CWE-326", "B402": "CWE-77", "B403": "CWE-312",
                "B404": "CWE-544", "B405": "CWE-489", "B406": "CWE-78",
                "B407": "CWE-326", "B408": "CWE-377", "B409": "CWE-434",
                "B410": "CWE-489", "B411": "CWE-95", "B412": "CWE-208",
                "B413": "CWE-312", "B414": "CWE-327", "B415": "CWE-319",
                "B416": "CWE-77", "B417": "CWE-78", "B418": "CWE-78",
                "B419": "CWE-78", "B420": "CWE-78", "B421": "CWE-89",
                "B422": "CWE-78", "B423": "CWE-708", "B424": "CWE-732",
                "B425": "CWE-269", "B426": "CWE-710", "B427": "CWE-190",
                "B428": "CWE-190", "B429": "CWE-78", "B430": "CWE-190",
                "B431": "CWE-78", "B432": "CWE-78", "B433": "CWE-269",
                "B434": "CWE-79", "B435": "CWE-79", "B436": "CWE-184",
                "B437": "CWE-489", "B438": "CWE-489", "B439": "CWE-710",
                "B440": "CWE-489", "B441": "CWE-522", "B442": "CWE-502",
                "B443": "CWE-643", "B501": "CWE-203", "B502": "CWE-489",
                "B503": "CWE-778", "B504": "CWE-22", "B505": "CWE-78",
            }
            cwe_id = cwe_map.get(test_id)

        # File/lines
        filename = r.get("filename", "")
        line = r.get("line")
        
        finding = Finding(
            title=f"[Bandit] {r.get('test_name', 'Unknown')}",
            severity=sev,
            scanner_source="bandit",
            raw_output=r,
            cwe_id=cwe_id,
            language="python",
            file_path=filename,
            line_start=line,
            line_end=line,
            snippet=r.get("code"),
            description=r.get("issue_text"),
            impact=r.get("issue_text"),
            remediation=r.get("issue_text"),
            confidence=conf,
        )
        findings.append(finding)

    return findings


class BanditAdapter:
    """Adapter class for Bandit static analysis scanner."""

    scanner_name = "bandit"

    def __init__(self, config: dict | None = None):
        self.config = config or {}

    def parse(self, output: dict) -> list[Finding]:
        return parse_bandit(output)

    def run(self, target: str) -> list[Finding]:
        """Run Bandit on target path and return canonical Findings."""
        import subprocess
        if not os.path.isfile("/usr/local/bin/bandit") and not shutil_which("bandit"):
            return []
        result = subprocess.run(
            ["bandit", "-f", "json", "-q", target],
            capture_output=True, text=True, timeout=300,
        )
        try:
            data = json.loads(result.stdout) if result.stdout else {"results": []}
        except json.JSONDecodeError:
            data = {"results": []}
        return self.parse(data)


def shutil_which(cmd: str) -> bool:
    """Check if command is available."""
    import shutil
    return shutil.which(cmd) is not None


if __name__ == "__main__":
    input_data = json.load(sys.stdin)
    findings = parse_bandit(input_data)
    print(json.dumps([f.to_dict() for f in findings], indent=2, default=str))
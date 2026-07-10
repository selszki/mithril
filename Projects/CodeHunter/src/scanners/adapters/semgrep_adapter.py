#!/usr/bin/env python3
"""
Semgrep Adapter — normalizes Semgrep JSON output to CodeHunter canonical Finding schema.
Usage: python3 -m scanners.adapters.semgrep_adapter < semgrep_output.json
"""

import sys
import json
from scanners.canonical import Finding, Severity, ScannerSource

SEMGREP_RULE_SEVERITY = {
    "ERROR": "HIGH",
    "WARNING": "MEDIUM",
    "WARNING": "LOW",
    "INFORMATIONAL": "INFO",
}


def parse_semgrep(output: dict) -> list[Finding]:
    """Convert Semgrep JSON output to list of canonical Findings."""
    results = []
    raw_results = output.get("results", output) if isinstance(output, dict) else output
    
    if not isinstance(raw_results, list):
        raw_results = raw_results.get("results", [])

    for r in raw_results:
        # Map Semgrep severity
        raw_sev = r.get("severity", "WARNING")
        if isinstance(raw_sev, str):
            raw_sev = raw_sev.upper()
            sev: Severity = SEMGREP_RULE_SEVERITY.get(raw_sev, "MEDIUM")
        else:
            sev = "MEDIUM"

        # Extract CWE from rule ID (e.g. "java.lang.security.audit.crlf-injection.crlf-injection" → no CWE)
        # Semgrep uses its own rule IDs; extract CWE if present in extra or metadata
        cwe_id = None
        extra = r.get("extra", {})
        metadata = extra.get("metadata", {})
        if isinstance(metadata, dict):
            cwe_id = metadata.get("cweCategory") or metadata.get("cwe", [None])[0] if metadata.get("cwe") else None

        # CVSS from semgrep SVC fields
        cvss_score = extra.get("cvss") or None
        cvss_vector = None

        # File/lines
        path = r.get("path", "")
        start = r.get("start", {})
        end = r.get("end", {})
        line_start = start.get("line") if isinstance(start, dict) else None
        line_end = end.get("line") if isinstance(end, dict) else None

        # Snippet
        lines = extra.get("lines", "")
        snippet = r.get("extra", {}).get("lines") if isinstance(extra, dict) else ""
        if not snippet and line_start and line_end:
            snippet = f"Lines {line_start}–{line_end}"

        # Description / title
        title = r.get("check", "")
        msg = extra.get("message", "") if isinstance(extra, dict) else ""
        if msg:
            title = f"{title}: {msg[:120]}"

        finding = Finding(
            title=title,
            severity=sev,
            scanner_source="semgrep",
            raw_output=r,
            cwe_id=cwe_id,
            cvss_score=cvss_score,
            cvss_vector=cvss_vector,
            language=infer_language(path),
            file_path=path,
            line_start=line_start,
            line_end=line_end,
            snippet=snippet,
            description=msg,
            remediation=extra.get("fix") if isinstance(extra, dict) else None,
        )
        results.append(finding)

    return results


def infer_language(path: str) -> str | None:
    ext_map = {
        ".py": "python", ".js": "javascript", ".ts": "typescript",
        ".java": "java", ".go": "go", ".rb": "ruby", ".rs": "rust",
        ".c": "c", ".cpp": "cpp", ".cs": "csharp", ".php": "php",
        ".js": "javascript", ".jsx": "javascript", ".tsx": "typescript",
        ".vue": "vue", ".yaml": "yaml", ".yml": "yaml", ".tf": "terraform",
        ".sh": "bash", ".json": "json", ".xml": "xml", ".html": "html",
    }
    import os.path
    _, ext = os.path.splitext(path)
    return ext_map.get(ext.lower())


if __name__ == "__main__":
    input_data = json.load(sys.stdin)
    findings = parse_semgrep(input_data)
    print(json.dumps([f.to_dict() for f in findings], indent=2, default=str))


class SemgrepAdapter:
    """Adapter class for Semgrep static analysis scanner."""

    scanner_name = "semgrep"

    def __init__(self, config: dict | None = None):
        self.config = config or {}

    def parse(self, output: dict) -> list[Finding]:
        return parse_semgrep(output)

    def run(self, target: str) -> list[Finding]:
        """Run Semgrep on target path and return canonical Findings."""
        import subprocess
        import shutil
        if not shutil.which("semgrep"):
            return []
        result = subprocess.run(
            ["semgrep", "--json", "--quiet", target],
            capture_output=True, text=True, timeout=300,
        )
        try:
            data = json.loads(result.stdout) if result.stdout else {"results": []}
        except json.JSONDecodeError:
            data = {"results": []}
        return self.parse(data)

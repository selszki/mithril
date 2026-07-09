"""
CodeHunter Canonical Schema
Every scanner adapter outputs in this format — this is the contract between the
scanner pipeline, the RAG database, and the VS Code extension.
"""

from dataclasses import dataclass, field, asdict
from typing import Optional, Literal
from datetime import datetime, timezone
import uuid

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
Confidence = Literal["HIGH", "MEDIUM", "LOW"]
ScannerSource = Literal["semgrep", "bandit", "trivy", "gitleaks", "gosec", "grype", "nuclei", "community"]


@dataclass
class Finding:
    """Canonical finding — all scanner outputs normalize to this schema."""
    title: str
    severity: Severity
    scanner_source: ScannerSource
    # Optional fields
    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    user_id: Optional[str] = None
    raw_output: Optional[dict] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    cwe_id: Optional[str] = None
    cve_id: Optional[str] = None
    language: Optional[str] = None
    framework: Optional[str] = None
    file_path: Optional[str] = None
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    snippet: Optional[str] = None
    description: Optional[str] = None
    impact: Optional[str] = None
    remediation: Optional[str] = None
    request_payload: Optional[str] = None
    response_payload: Optional[str] = None
    poc_url: Optional[str] = None
    confidence: Confidence = "MEDIUM"
    is_verified: bool = False
    is_false_positive: bool = False
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))

    def to_dict(self) -> dict:
        d = asdict(self)
        d["created_at"] = self.created_at.isoformat()
        d["updated_at"] = self.updated_at.isoformat()
        return d

    @staticmethod
    def from_dict(d: dict) -> "Finding":
        d = d.copy()
        if "created_at" in d and isinstance(d["created_at"], str):
            d["created_at"] = datetime.fromisoformat(d["created_at"])
        if "updated_at" in d and isinstance(d["updated_at"], str):
            d["updated_at"] = datetime.fromisoformat(d["updated_at"])
        return Finding(**d)

    def to_db_tuple(self) -> tuple:
        return (
            self.id, self.user_id, self.scanner_source, self.raw_output,
            self.title, self.severity, self.cvss_score, self.cvss_vector,
            self.cwe_id, self.cve_id, self.language, self.framework,
            self.file_path, self.line_start, self.line_end, self.snippet,
            self.description, self.impact, self.remediation,
            self.request_payload, self.response_payload, self.poc_url,
            self.confidence, self.is_verified, self.is_false_positive
        )


# CWE ID → label mapping (top 30 bug classes)
CWE_MAP = {
    "CWE-79": "XSS",
    "CWE-89": "SQL Injection",
    "CWE-22": "Path Traversal",
    "CWE-78": "Command Injection",
    "CWE-306": "Missing Auth",
    "CWE-287": " Improper Auth",
    "CWE-352": "CSRF",
    "CWE-434": "Unrestricted Upload",
    "CWE-94": "Code Injection",
    "CWE-78": "OS Command Injection",
    "CWE-200": "Info Exposure",
    "CWE-476": "NULL Pointer",
    "CWE-502": "Deserialization",
    "CWE-601": "Open Redirect",
    "CWE-918": "SSRF",
    "CWE-611": "XXE",
    "CWE-77": "Command Injection",
    "CWE-862": "Missing Auth",
    "CWE-639": "Auth Bypass",
    "CWE-798": "Hardcoded Creds",
    "CWE-327": "Weak Crypto",
    "CWE-522": "Weak Auth",
    "CWE-295": "Cert Validation",
    "CWE-732": "Permissive perms",
    "CWE-269": "Privilege Escalation",
    "CWE-284": "Access Control",
    "CWE-190": "Int Overflow",
    "CWE-838": "Encoding Issue",
    "CWE-295": "TLS Cert Validation",
}

# Severity → CVSS 3.1 base score approximation
SEVERITY_CVSS = {
    "CRITICAL": 9.0,
    "HIGH": 7.0,
    "MEDIUM": 5.0,
    "LOW": 2.5,
    "INFO": 0.0,
}

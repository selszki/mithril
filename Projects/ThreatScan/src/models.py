#!/usr/bin/env python3
"""
ThreatScan Shared Models — 5-Layer File Pre-Execution Scanner
"""
from enum import Enum
from typing import Optional
from dataclasses import dataclass, field
from pydantic import BaseModel, Field


class Layer(str, Enum):
    VIRUSTOTAL = "virustotal"
    CLAMAV = "clamav"
    AST = "ast"
    LLM = "llm"
    YARA = "yara"


class Verdict(str, Enum):
    CLEAN = "clean"          # All layers passed
    SUSPICIOUS = "suspicious"  # One or more layers flagged
    DANGEROUS = "dangerous"    # Multiple layers flagged, high confidence
    ERROR = "error"           # Scanner error, default to safe


class ThreatLevel(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ── Layer Results ────────────────────────────────────────────────────────────

@dataclass
class LayerResult:
    layer: str
    passed: bool
    score: int          # 0-100, higher = more dangerous
    verdict: str        # clean / suspicious / dangerous
    details: str        # Human-readable summary
    indicators: list[str] = field(default_factory=list)  # ["cmd_injection", "base64_payload"]
    raw_data: dict = field(default_factory=dict)
    duration_ms: int = 0


@dataclass
class ScanRequest:
    file_path: Optional[str] = None
    file_hash: Optional[str] = None        # If file already hashed
    file_size: Optional[int] = None         # Bytes
    mime_type: Optional[str] = None
    upload_id: Optional[str] = None         # For streaming
    bypass_layers: list[str] = field(default_factory=list)


@dataclass
class ScanResult:
    request_id: str
    file_hash: str          # SHA-256
    layers: list[LayerResult]
    verdict: Verdict
    threat_level: ThreatLevel
    overall_score: int      # 0-100
    blocked: bool           # True if should prevent execution
    summary: str            # One-line human summary
    indicators: list[str]  # All indicators across layers
    recommendations: list[str]
    scan_time_ms: int
    quarantined: bool = False


class ScanStatus(BaseModel):
    scan_id: str
    status: str   # queued / scanning / complete / error
    progress_pct: int = 0
    layers_complete: list[str] = []
    current_layer: Optional[str] = None
    verdict: Optional[Verdict] = None
    threat_level: Optional[ThreatLevel] = None


class ThreatIndicator(BaseModel):
    type: str        # cmd_injection, embedded_exe, obfuscated_js, etc.
    layer: str       # Which scanner caught it
    severity: str    # HIGH / MEDIUM / LOW
    description: str
    location: Optional[str] = None   # "line 42", "function main()"
    confidence: float = 1.0  # 0.0-1.0


# ── AST Patterns ─────────────────────────────────────────────────────────────

class Language(str, Enum):
    JAVASCRIPT = "javascript"
    TYPESCRIPT = "typescript"
    PYTHON = "python"
    BASH = "bash"
    POWERSHELL = "powershell"
    GO = "go"
    RUST = "rust"
    PHP = "php"
    RUBY = "ruby"
    JAVA = "java"
    C = "c"
    CSHARP = "csharp"


PATTERN_CATEGORIES = {
    "injection": ["command_injection", "sql_injection", "template_injection", "code_injection"],
    "obfuscation": ["encoded_payload", "packed_binary", "反 obfuscation", "string_concatenation"],
    "dangerous_api": ["eval", "exec", "system", "subprocess", "os.system", "child_process.exec"],
    "network": ["http_request", "socket", "curl", "wget", "fetch", "requests.post"],
    "persistence": ["cron", "registry", "autostart", "launch_agent", "service_install"],
    "exfiltration": ["file_write_sensitive", "exfil_http", "dns_tunnel", "base64_exfil"],
}
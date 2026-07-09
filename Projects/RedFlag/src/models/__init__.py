#!/usr/bin/env python3
"""
RedFlag Models — All Pydantic models for API request/response validation.
Includes both the original RedFlag models and the Agent Observer models.
"""
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field, EmailStr
import uuid


# ── Enums ──────────────────────────────────────────────────────────────────
class ExposureLevel(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ThreatLevel(str, Enum):
    CLEAN = "CLEAN"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class ScanType(str, Enum):
    FULL = "full"
    DNS = "dns"
    BREACH = "breach"
    HIBP = "hibp"
    DARKWEB = "darkweb"
    PHISHING = "phishing"
    TLS = "tls"
    EMAIL_SECURITY = "email_security"
    PORTS = "ports"


class AlertSeverity(str, Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class AlertType(str, Enum):
    BREACH_FOUND = "breach_found"
    DARKWEB_HIT = "darkweb_hit"
    HIBP_EXPOSURE = "hibp_exposure"
    PHISHING_DETECTED = "phishing_detected"
    DNS_CHANGE = "dns_change"
    NEW_SUBDOMAIN = "new_subdomain"
    TLS_EXPIRING = "tls_expiring"
    PORT_EXPOSED = "port_exposed"
    LOOKALIKE_DOMAIN = "lookalike_domain"
    SPEAR_PHISHING = "spear_phishing"
    SCORE_THRESHOLD = "score_threshold"
    # Agent Observer alert types
    AGENT_CODE_LOW_SCORE = "agent_code_low_score"
    AGENT_SECURITY_VULNERABILITY = "agent_security_vulnerability"
    AGENT_ARCHITECTURE_ANTI_PATTERN = "agent_architecture_anti_pattern"
    AGENT_NEW_PATTERN = "agent_new_pattern"
    AGENT_DEPENDENCY_RISK = "agent_dependency_risk"
    AGENT_DORMANT = "agent_dormant"
    AGENT_SUSPECTED_COMPROMISED = "agent_suspected_compromised"
    AGENT_RATE_LIMIT_WARNING = "agent_rate_limit_warning"
    REFERENCE_DB_STALE = "reference_db_stale"
    REFERENCE_DB_LOW_COVERAGE = "reference_db_low_coverage"


class MITRETactic(str, Enum):
    RECON = "reconnaissance"
    RESOURCE = "resource_development"
    INITIAL_ACCESS = "initial_access"
    CREDENTIAL_ACCESS = "credential_access"
    DISCOVERY = "discovery"
    COLLECTION = "collection"
    EXFILTRATION = "exfiltration"
    IMPACT = "impact"


# ── Agent Observer Enums ────────────────────────────────────────────────────
class AgentStatus(str, Enum):
    ACTIVE = "active"
    DORMANT = "dormant"
    SUSPENDED = "suspended"
    REVOKED = "revoked"


class IssueSeverity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class IssueType(str, Enum):
    SECURITY_VULNERABILITY = "security_vulnerability"
    ANTI_PATTERN = "anti_pattern"
    ARCHITECTURE_SMELL = "architecture_smell"
    DEPENDENCY_RISK = "dependency_risk"
    STYLE_DEVIATION = "style_deviation"
    PERFORMANCE = "performance"
    DATA_LEAK = "data_leak"


# ── Original RedFlag Models ─────────────────────────────────────────────────
class MonitorEntryCreate(BaseModel):
    email: EmailStr
    domain: str = Field(default="")
    scan_interval_hours: int = Field(default=24, ge=1, le=720)


class MonitorEntry(MonitorEntryCreate):
    id: int
    threat_score: int = Field(ge=0, le=100)
    exposure_level: ExposureLevel
    last_scan: Optional[datetime] = None
    active: bool = True
    created_at: datetime

    class Config:
        from_attributes = True


class DNSScanResult(BaseModel):
    domain: str
    threat_score: int = Field(ge=0, le=100)
    threat_level: ThreatLevel
    risks: list[str] = []
    whois: dict = {}
    subdomains: dict = {}
    tls: dict = {}
    email_security: dict = {}
    ports: dict = {}
    scan_time: datetime


class BreachResult(BaseModel):
    email: str
    sources_checked: int = 0
    sources_with_breaches: int = 0
    total_breaches: int = 0
    all_breaches: list[dict] = []
    breach_sources: list[str] = []
    data_types_exposed: list[str] = []
    exposure_score: int = Field(ge=0, le=100)
    exposure_level: ExposureLevel
    scan_time: datetime


class HIBPResult(BaseModel):
    email: str
    breached: bool
    breach_count: int = 0
    breaches: list[dict] = []
    has_pastes: bool = False
    paste_count: int = 0
    exposure_level: ExposureLevel
    scan_time: datetime


class DarkWebResult(BaseModel):
    email: str
    found: bool
    total_hits: int = 0
    threat_score: int = Field(ge=0, le=100)
    exposure_level: ExposureLevel
    critical_count: int = 0
    high_count: int = 0
    medium_count: int = 0
    hits: list[dict] = []
    scan_time: datetime


class PhishingResult(BaseModel):
    score: int = Field(ge=0, le=100)
    verdict: str
    indicators: list[dict] = []
    impersonated_brand: Optional[str] = None
    lookalike_domain: Optional[str] = None
    reply_to_mismatch: bool = False
    urgency_score: int = Field(ge=0, le=10)
    dangerous_attachments: list[dict] = []
    recommendations: list[str] = []
    scan_time: datetime


class FullScanResult(BaseModel):
    email: str
    domain: str = ""
    scan_time: datetime
    breach: Optional[BreachResult] = None
    hibp: Optional[HIBPResult] = None
    darkweb: Optional[DarkWebResult] = None
    dns: Optional[DNSScanResult] = None
    phishing: Optional[PhishingResult] = None
    threat_score: int = Field(ge=0, le=100)
    exposure_level: ExposureLevel


class Alert(BaseModel):
    id: int
    entry_id: int
    alert_type: AlertType
    severity: AlertSeverity
    message: str
    findings: int = 0
    resolved: bool = False
    created_at: datetime

    class Config:
        from_attributes = True


class AlertCreate(BaseModel):
    entry_id: int
    alert_type: AlertType
    severity: AlertSeverity
    message: str
    findings: int = 0


class DashboardSummary(BaseModel):
    total_monitored: int = 0
    critical: int = 0
    high: int = 0
    medium: int = 0
    low: int = 0
    total_alerts: int = 0
    unresolved_alerts: int = 0


class ScanHistoryEntry(BaseModel):
    id: int
    email: str
    domain: str
    scan_type: ScanType
    threat_score: int = Field(ge=0, le=100)
    findings: dict = {}
    scanned_at: datetime

    class Config:
        from_attributes = True


# ── Agent Observer Models ────────────────────────────────────────────────────
class AgentProfile(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    name: str = Field(..., min_length=1, max_length=128)
    owner_email: str = Field(...)
    repo_url: Optional[str] = None
    language: str = Field(...)
    framework: Optional[str] = None
    capabilities: list[str] = Field(default_factory=list)
    status: AgentStatus = AgentStatus.ACTIVE
    registered_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_heartbeat: Optional[datetime] = None
    review_threshold: float = Field(default=60.0, ge=0, le=100)
    tags: list[str] = Field(default_factory=list)
    agent_secret_hash: Optional[str] = None

    class Config:
        from_attributes = True


class AgentRegisterRequest(BaseModel):
    name: str = Field(..., min_length=1, max_length=128)
    owner_email: str = Field(...)
    repo_url: Optional[str] = None
    language: str = Field(...)
    framework: Optional[str] = None
    capabilities: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)
    review_threshold: float = Field(default=60.0, ge=0, le=100)


class AgentHeartbeat(BaseModel):
    agent_id: str
    status: AgentStatus = AgentStatus.ACTIVE
    active_task: Optional[str] = None
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class AgentResponse(AgentProfile):
    class Config:
        from_attributes = True


class CodeSubmission(BaseModel):
    agent_id: str
    code: str = Field(..., min_length=1)
    language: str = Field(...)
    file_path: str = Field(...)
    commit_hash: Optional[str] = None
    event_type: str = Field(default="diff")


class ReviewJob(BaseModel):
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    agent_id: str
    status: str = Field(default="queued")
    submitted_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None
    language: str
    file_path: str
    code_preview: str = Field(...)


class CodeIssue(BaseModel):
    severity: IssueSeverity
    type: IssueType
    title: str
    description: str
    location: str = Field(...)
    reference_pattern: Optional[str] = None
    suggestion: str
    cwe_id: Optional[str] = None
    cvss_score: Optional[float] = Field(default=None, ge=0, le=10)


class ReferenceComparison(BaseModel):
    reference_file: str
    reference_repo: str
    similarity_score: float = Field(..., ge=0, le=1)
    agent_deviation: str = Field(...)
    reference_strength: str = Field(...)
    suggestion: str


class CodeAnalysisResult(BaseModel):
    job_id: str
    agent_id: str
    file_path: str
    commit_hash: Optional[str] = None
    language: str
    overall_score: float = Field(..., ge=0, le=100)
    issues: list[CodeIssue] = Field(default_factory=list)
    reference_comparisons: list[ReferenceComparison] = Field(default_factory=list)
    recommendations: list[str] = Field(default_factory=list)
    processing_time_ms: int = 0
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    class Config:
        from_attributes = True


class ReferenceDBStats(BaseModel):
    total_patterns: int = 0
    by_language: dict[str, int] = Field(default_factory=dict)
    by_pattern_type: dict[str, int] = Field(default_factory=dict)
    average_quality_score: float = 0.0
    last_indexed: Optional[datetime] = None


class ApiResponse(BaseModel):
    status: str
    message: str = ""
    data: Optional[dict] = None


class PaginatedResponse(BaseModel):
    items: list
    total: int
    page: int
    page_size: int

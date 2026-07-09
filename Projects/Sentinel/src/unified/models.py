"""
Unified Threat Models — MITHRIL Intelligence Layer
All shared models for cross-product threat correlation and CVE enrichment.
OCSF-compliant where applicable, MITRE ATT&CK v14 aligned.
"""
from datetime import datetime
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field


class ThreatLevel(str, Enum):
    CLEAN = "clean"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class DataClassification(str, Enum):
    ZERO = "zero"           # Server never sees or stores
    ENCRYPTED = "encrypted" # Stored but always encrypted at rest
    PSEUDONYMOUS = "pseudonymous"
    AGGREGATED = "aggregated"
    PUBLIC = "public"


class SourceProduct(str, Enum):
    SENTINEL = "sentinel"
    REDFLAG = "redflag"
    GHOSTOUT = "ghostout"
    CODEHUNTER = "codehunter"
    WARDEN = "warden"
    CODERGATE = "ciphergate"


# ── CVE Models ──────────────────────────────────────────────────────────────

class CVSSVector(str, Enum):
    V31 = "3.1"
    V30 = "3.0"
    V2 = "2.0"


class CVSSSeverity(str, Enum):
    NONE = "none"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class CVEStatus(str, Enum):
    PUBLISHED = "published"
    RESERVED = "reserved"
    REJECTED = "rejected"
    MODIFIED = "modified"


class CVSS(BaseModel):
    version: str = "3.1"
    base_score: float = Field(ge=0, le=10)
    base_severity: CVSSSeverity
    vector_string: str = ""


class CWEWeakness(BaseModel):
    id: str  # e.g. "CWE-89"
    name: str
    description: str


class CVERecord(BaseModel):
    cve_id: str           # e.g. "CVE-2024-1234"
    status: CVEStatus
    published: datetime
    modified: datetime
    description: str
    cvss: Optional[CVSS] = None
    cwe: list[CWEWeakness] = Field(default_factory=list)
    kev: bool = False     # CISA KEV catalog entry
    kev_date_added: Optional[str] = None
    vendor_advisory: list[str] = Field(default_factory=list)
    references: list[str] = Field(default_factory=list)
    affected_products: list[str] = Field(default_factory=list)
    threat_score: int = Field(ge=0, le=100)
    threat_severity: ThreatLevel = ThreatLevel.MEDIUM

    def __init__(self, **data):
        super().__init__(**data)
        if self.cvss:
            self._enrich_from_cvss()

    def _enrich_from_cvss(self):
        if not self.cvss:
            return
        score = self.cvss.base_score
        sev = self.cvss.base_severity
        if score >= 9.0 or sev == CVSSSeverity.CRITICAL:
            self.threat_severity = ThreatLevel.CRITICAL
            self.threat_score = 90
        elif score >= 7.0 or sev == CVSSSeverity.HIGH:
            self.threat_severity = ThreatLevel.HIGH
            self.threat_score = 70
        elif score >= 4.0 or sev == CVSSSeverity.MEDIUM:
            self.threat_severity = ThreatLevel.MEDIUM
            self.threat_score = 40
        else:
            self.threat_severity = ThreatLevel.LOW
            self.threat_score = 20


# ── Unified Alert Models ──────────────────────────────────────────────────

class AlertSource(str, Enum):
    SENTINEL_SIEM = "sentinel:siem"
    SENTINEL_ANOMALY = "sentinel:anomaly"
    REDFLAG_BREACH = "redflag:breach"
    REDFLAG_DARKWEB = "redflag:darkweb"
    REDFLAG_DNS = "redflag:dns"
    REDFLAG_PHISHING = "redflag:phishing"
    REDFLAG_AGENT = "redflag:agent"
    GHOSTOUT_BROKER = "ghostout:broker"
    GHOSTOUT_EXPOSURE = "ghostout:exposure"
    CODEHUNTER_CVE = "codehunter:cve"
    CODEHUNTER_SCAN = "codehunter:scan"
    UNIFIED_CORRELATION = "unified:correlation"


class UnifiedAlert(BaseModel):
    alert_id: str                          # Global unique ID (source:uuid)
    source: AlertSource
    product: SourceProduct

    # Classification
    title: str
    description: str
    severity: ThreatLevel
    threat_score: int = Field(ge=0, le=100)

    # MITRE ATT&CK
    mitre_tactics: list[str] = []
    mitre_techniques: list[str] = []

    # Context
    indicator: str = ""          # IP, email, domain, CVE ID, etc.
    indicator_type: str = ""      # ip, email, domain, cve_id, hash
    first_seen: datetime
    last_seen: datetime
    event_count: int = 1
    related_alert_ids: list[str] = []

    # Attribution
    tags: list[str] = []
    classification: DataClassification = DataClassification.PSEUDONYMOUS

    # Enrichment
    cve: Optional[CVERecord] = None
    triage_summary: str = ""
    recommended_action: str = ""
    raw_signal: dict = Field(default_factory=dict)

    model_config = {"use_enum_values": True}


# ── Threat Score ───────────────────────────────────────────────────────────

class ThreatScoreProfile(BaseModel):
    indicator: str
    indicator_type: str
    overall_score: int = Field(ge=0, le=100)
    severity: ThreatLevel
    breakdown: dict = Field(default_factory=dict)  # per-product score
    signals: list[str] = []     # contributing signal names
    last_updated: datetime
    sources: list[SourceProduct] = []


# ── Dashboard ──────────────────────────────────────────────────────────────

class UnifiedDashboard(BaseModel):
    overall_risk_score: int = Field(ge=0, le=100)
    severity: ThreatLevel
    total_active_alerts: int = 0
    alerts_by_severity: dict[str, int] = {}
    alerts_by_product: dict[str, int] = {}
    alerts_by_tactic: dict[str, int] = {}
    top_indicators: list[str] = []
    top_cves: list[CVERecord] = []
    recent_cves: list[CVERecord] = []
    monitored_count: int = 0
    scan_coverage: dict[str, int] = {}  # product -> event count
    updated_at: datetime


# ── Correlation Rule ────────────────────────────────────────────────────────

class CorrelationRule(BaseModel):
    id: str
    name: str
    description: str
    window_seconds: int = 300
    conditions: list[dict] = Field(default_factory=list)
    min_indicators: int = 2
    severity: ThreatLevel
    mitre_tactics: list[str] = []
    mitre_techniques: list[str] = []
    enabled: bool = True

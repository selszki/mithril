"""
Shared Pydantic models for the MITHRIL platform.
All products and the gateway use these for cross-product communication.
"""
from __future__ import annotations
from typing import Optional, Literal
from datetime import datetime
from pydantic import BaseModel, Field
from enum import Enum


class ProductTier(str, Enum):
    FREE = "free"
    PLUS = "plus"
    LIFETIME = "lifetime"
    FAMILY = "family"


class DeploymentMode(str, Enum):
    MANAGED = "managed"
    SELF_HOSTED = "self_hosted"
    BOTH = "both"


class AlertSeverity(str, Enum):
    P1_CRITICAL = "P1_CRITICAL"  # Immediate action required
    P2_HIGH = "P2_HIGH"           # Action within 24h
    P3_MEDIUM = "P3_MEDIUM"       # Monitor, action within week
    P4_LOW = "P4_LOW"             # Informational
    P5_INFO = "P5_INFO"           # Debug/trivial


class AlertStatus(str, Enum):
    ACTIVE = "active"
    ACKNOWLEDGED = "acknowledged"
    ESCALATED = "escalated"
    RESOLVED = "resolved"
    FALSE_POSITIVE = "false_positive"


class AlertSource(str, Enum):
    REDFLAG = "redflag"
    THREATSCAN = "threatscan"
    SENTINEL = "sentinel"
    GHOSTOUT = "ghostout"
    CODEHUNTER = "codehunter"
    ARGUS = "argus"
    WARDEN = "warden"
    CIPHERGATE = "ciphergate"
    PASSKEYVAULT = "passkeyvault"
    STEALTHROUTE = "stealthroute"
    PLATFORM = "platform"  # Platform-generated (correlation, prediction)


class ProductRegistration(BaseModel):
    """Product registration manifest."""
    product_id: str
    name: str
    tier: ProductTier
    deployment_mode: set[DeploymentMode] = Field(default_factory=lambda: {DeploymentMode.BOTH})
    api_base: str  # Internal service URL
    public_url: Optional[str] = None
    description: str
    alert_sources: list[str] = Field(default_factory=list)
    cross_product_correlation: bool = False
    version: str = "1.0.0"
    docs_url: Optional[str] = None

    class Config:
        json_encoders = {
            set: lambda v: list(v)
        }


class Alert(BaseModel):
    """Unified alert format across all products."""
    id: str = Field(default="")  # empty string → engine auto-generates UUID
    source: AlertSource
    source_product: str  # e.g. "redflag", "ghostout"
    alert_type: str      # e.g. "breach_found", "dns_suspicious"
    severity: AlertSeverity
    status: AlertStatus = AlertStatus.ACTIVE
    title: str
    description: str
    org_id: str
    user_id: Optional[str] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)
    acknowledged_at: Optional[datetime] = None
    resolved_at: Optional[datetime] = None
    # Alert-specific payload (varies by alert_type)
    payload: dict = Field(default_factory=dict)
    # Cross-product correlation
    correlated: bool = False
    correlation_chain: list[str] = Field(default_factory=list)  # list of alert IDs
    correlation_score: Optional[float] = None  # 0-1 confidence
    # Source attribution
    raw_alert_id: Optional[str] = None  # original ID in source product
    raw_product: Optional[str] = None


class AlertSummary(BaseModel):
    """Lightweight alert for list views."""
    id: str
    source: AlertSource
    source_product: str
    alert_type: str
    severity: AlertSeverity
    status: AlertStatus
    title: str
    created_at: datetime
    correlated: bool = False


class CorrelatedIncident(BaseModel):
    """A cross-product correlated incident."""
    id: str
    title: str
    description: str
    severity: AlertSeverity
    status: AlertStatus
    org_id: str
    created_at: datetime
    alerts: list[str]  # alert IDs in this incident
    alert_sources: list[str]  # unique sources
    prediction: Optional[Prediction] = None
    resolution: Optional[str] = None  # notes on how it was resolved


class Prediction(BaseModel):
    """ML prediction on an alert or incident."""
    id: str
    model: str  # e.g. "alert_escalation_v1"
    prediction: str  # e.g. "likely_escalates_to_phishing"
    confidence: float  # 0-1
    explanation: str  # human-readable explanation
    suggested_actions: list[str] = Field(default_factory=list)
    created_at: datetime


class ProductStatus(BaseModel):
    """Runtime status of a registered product."""
    product_id: str
    status: Literal["online", "degraded", "offline", "unknown"]
    version: str
    last_heartbeat: datetime
    latency_ms: Optional[int] = None
    error_message: Optional[str] = None


class UsageRecord(BaseModel):
    """Per-product usage record for billing."""
    org_id: str
    product_id: str
    metric: str  # e.g. "scans", "alerts", "storage_gb"
    value: float
    period_start: datetime
    period_end: datetime


class InvoiceLineItem(BaseModel):
    product_id: str
    product_name: str
    description: str
    quantity: float
    unit: str  # e.g. "scans", "seats", "gb"
    unit_price_cents: int
    total_cents: int


class Invoice(BaseModel):
    id: str
    org_id: str
    period_start: datetime
    period_end: datetime
    line_items: list[InvoiceLineItem]
    subtotal_cents: int
    tax_cents: int
    total_cents: int
    status: Literal["draft", "finalized", "paid", "overdue"]


class OrgProfile(BaseModel):
    id: str
    name: str
    tier: ProductTier
    created_at: datetime
    mrr_cents: int  # monthly recurring revenue
    seats: int
    products: list[str]  # active product IDs

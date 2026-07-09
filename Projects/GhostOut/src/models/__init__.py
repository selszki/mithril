#!/usr/bin/env python3
"""
GhostOut Models — Pydantic models shared across the application.

All enums and Pydantic models are defined here to avoid circular imports.
Modules import directly from this file: `from models import DataBroker, BrokerCategory, ...`
"""
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field, EmailStr


# ── Enums ────────────────────────────────────────────────────────────────────

class RemovalFramework(str, Enum):
    GDPR = "gdpr"
    CCPA = "ccpa"
    CPRA = "cpra"
    BSI = "bsi"
    GENERIC = "generic"


class RemovalStatus(str, Enum):
    PENDING = "pending"
    SUBMITTED = "submitted"
    ACKNOWLEDGED = "acknowledged"
    COMPLETED = "completed"
    DENIED = "denied"
    REAPPEARED = "reappeared"
    FAILED = "failed"


class BrokerCategory(str, Enum):
    PEOPLE_SEARCH = "people_search"
    DATA_BROKER = "data_broker"
    BACKGROUND_CHECK = "background_check"
    MARKETING = "marketing"
    FINANCIAL = "financial"
    HEALTH = "health"
    SOCIAL_MEDIA = "social_media"
    GOVERNMENT = "government"
    BREACH_LEAK = "breach_leak"


class ScanStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETE = "complete"
    FAILED = "failed"
    NO_PROFILE = "no_profile_found"


class RiskLevel(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


# ── Core Domain Models ────────────────────────────────────────────────────────

class IdentityInput(BaseModel):
    full_name: Optional[str] = None
    first_name: Optional[str] = None
    last_name: Optional[str] = None
    email: Optional[EmailStr] = None
    phone: Optional[str] = None
    address: Optional[str] = None
    city: Optional[str] = None
    state: Optional[str] = None
    zip_code: Optional[str] = None
    date_of_birth: Optional[str] = None

    def display_name(self) -> str:
        if self.full_name:
            return self.full_name
        parts = [p for p in [self.first_name, self.last_name] if p]
        return " ".join(parts) or (self.email or self.phone or "Unknown")


class DataBroker(BaseModel):
    id: str
    name: str
    url: str
    category: BrokerCategory
    coverage: list[str] = Field(default_factory=list)
    removal_url: Optional[str] = None
    requires_auth: bool = False
    requires_verification: bool = False
    verification_method: Optional[str] = None
    requires_postal: bool = False
    framework: RemovalFramework = RemovalFramework.GENERIC
    scrape_difficulty: str = "medium"
    notes: str = ""
    is_active: bool = True

    def removal_url_for(self, identity: "IdentityInput") -> Optional[str]:
        if not self.removal_url:
            return None
        url = self.removal_url
        for field, val in identity.model_dump().items():
            if val:
                url = url.replace(f"{{{field}}}", str(val))
        return url


class BrokerProfile(BaseModel):
    broker_id: str
    broker_name: str
    url: str
    found: bool
    risk_level: RiskLevel = RiskLevel.LOW
    data_types: list[str] = Field(default_factory=list)
    scrape_result: str = ""
    screenshot_path: Optional[str] = None
    detected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    verified: bool = False


class ScanResult(BaseModel):
    broker: DataBroker
    profile: BrokerProfile
    scan_status: ScanStatus
    error_message: str = ""


class RemovalRequest(BaseModel):
    id: str
    broker_id: str
    broker_name: str
    identity_hash: str
    framework: RemovalFramework
    status: RemovalStatus = RemovalStatus.PENDING
    request_url: Optional[str] = None
    request_email: Optional[str] = None
    submitted_at: Optional[datetime] = None
    acknowledged_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    denied_reason: str = ""
    follow_ups: list[datetime] = Field(default_factory=list)
    notes: str = ""
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class RemovalCampaign(BaseModel):
    id: str
    identity_hash: str
    identity_display: str
    created_at: datetime
    completed_count: int = 0
    pending_count: int = 0
    denied_count: int = 0
    total_count: int = 0
    status_breakdown: dict[str, int] = Field(default_factory=dict)


class ScanCampaign(BaseModel):
    id: str
    identity: IdentityInput
    identity_hash: str
    identity_display: str
    status: ScanStatus = ScanStatus.PENDING
    brokers_scanned: int = 0
    profiles_found: int = 0
    high_risk_count: int = 0
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    results: list[ScanResult] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class ScanSummary(BaseModel):
    total_brokers_scanned: int = 0
    profiles_found: int = 0
    high_risk: int = 0
    medium_risk: int = 0
    low_risk: int = 0
    by_category: dict[str, int] = Field(default_factory=dict)
    removal_campaign_id: Optional[str] = None


# ── API Request/Response Models ──────────────────────────────────────────────

class ScanRequest(BaseModel):
    email: Optional[EmailStr] = None
    phone: Optional[str] = None
    full_name: Optional[str] = None
    address: Optional[str] = None
    city: Optional[str] = None
    state: Optional[str] = None
    zip_code: Optional[str] = None
    scan_interval_hours: int = 24


class ScanResponse(BaseModel):
    campaign_id: str
    status: str
    profiles_found: int
    high_risk: int
    medium_risk: int
    low_risk: int
    summary: ScanSummary


class DashboardSummary(BaseModel):
    total_campaigns: int = 0
    active_monitored: int = 0
    total_profiles_found: int = 0
    pending_removals: int = 0
    completed_removals: int = 0
    denied_removals: int = 0
    by_category: dict[str, int] = Field(default_factory=dict)
    by_risk: dict[str, int] = Field(default_factory=dict)

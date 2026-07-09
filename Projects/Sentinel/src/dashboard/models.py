"""
Sentinel Dashboard Models — OCSF Alert + Unified Dashboard schemas.
Extends Sentinel's API models for the unified MITHRIL dashboard.
"""
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field


class SentinelDashboardStats(BaseModel):
    """Extended dashboard stats combining Sentinel SIEM + RedFlag threats."""
    # Sentinel stats
    events_24h: int = 0
    active_sources: int = 0
    open_alerts: int = 0
    severity_breakdown: dict[str, int] = {}
    top_sources: list[dict] = []

    # RedFlag stats (populated via cross-product ingestion)
    redflag_monitored: int = 0
    redflag_unresolved_alerts: int = 0
    redflag_critical: int = 0
    redflag_high: int = 0

    # Unified correlation stats
    correlated_threats: int = 0
    top_threat_score: int = 0

    # CVE stats
    recent_cves: int = 0
    kev_entries: int = 0

    # Timestamps
    updated_at: datetime = Field(default_factory=lambda: datetime.utcnow())


class CorrelatedThreatSummary(BaseModel):
    """Summary view of a correlated threat for the dashboard."""
    correlation_id: str
    title: str
    severity: str
    threat_score: int = Field(ge=0, le=100)
    event_count: int = 0
    sources: list[str] = []
    mitre_tactics: list[str] = []
    recommended_action: str = ""
    first_seen: Optional[datetime] = None
    last_seen: Optional[datetime] = None


class UnifiedThreatFeed(BaseModel):
    """Combined threat feed: Sentinel alerts + RedFlag alerts + correlated threats."""
    alerts: list[dict] = Field(default_factory=list)
    correlated_threats: list[CorrelatedThreatSummary] = Field(default_factory=list)
    recent_cves: list[dict] = Field(default_factory=list)
    total_count: int = 0
    updated_at: datetime = Field(default_factory=lambda: datetime.utcnow())


class CVESummary(BaseModel):
    """Lightweight CVE for dashboard display."""
    cve_id: str
    base_score: float
    base_severity: str
    description: str
    published: Optional[datetime] = None
    kev: bool = False
    threat_score: int = 0
    threat_severity: str = "medium"

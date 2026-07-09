"""
RedFlag Dashboard Models — Pydantic schemas for the dashboard API.
"""
from datetime import datetime
from typing import Optional
from pydantic import BaseModel, Field


class MonitorEntryDetail(BaseModel):
    """Full detail view of a monitored entry."""
    id: int
    email: str
    domain: str
    scan_interval_hours: int
    threat_score: int = Field(ge=0, le=100)
    exposure_level: str
    last_scan: Optional[datetime] = None
    active: bool = True
    created_at: datetime
    history: list[dict] = Field(default_factory=list)


class ScanResultDetail(BaseModel):
    """Detailed scan result for a monitored entry."""
    email: str
    domain: str
    scan_time: datetime
    breach_summary: dict = {}
    darkweb_summary: dict = {}
    dns_summary: dict = {}
    threat_score: int = Field(ge=0, le=100)
    exposure_level: str


class BreachSourceBreakdown(BaseModel):
    """Breach source breakdown for an email."""
    hibp: int = 0
    dehashed: int = 0
    leakcheck: int = 0
    other: int = 0


class DataTypeExposure(BaseModel):
    """Data types exposed across all breaches."""
    counts: dict[str, int] = Field(default_factory=dict)
    most_common: list[tuple[str, int]] = Field(default_factory=list)


class ExposureTimelinePoint(BaseModel):
    """One point in the threat score timeline."""
    date: str
    max_score: int = 0
    avg_score: float = 0.0


class AgentMonitorSummary(BaseModel):
    """Summary of all agent activity for RedFlag Observer."""
    total_agents: int = 0
    active_agents: int = 0
    dormant_agents: int = 0
    avg_score: float = 0.0
    recent_alerts: int = 0
    regression_alerts: int = 0

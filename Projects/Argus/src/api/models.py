"""Pydantic v2 models for Argus Security Intelligence Platform."""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, Literal
from uuid import uuid4

from pydantic import BaseModel, Field, field_validator


class FindingSeverity(str, Enum):
    """Severity levels for vulnerabilities."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class FindingSource(str, Enum):
    """Sources of vulnerability data."""

    NVD = "NVD"
    GHSA = "GHSA"
    OSV = "OSV"
    CISA_KEV = "CISA_KEV"
    COMMUNITY = "COMMUNITY"


class AlertChannel(str, Enum):
    """Alert delivery channels."""

    TELEGRAM = "telegram"
    EMAIL = "email"


class AlertStatus(str, Enum):
    """Alert delivery status."""

    SENT = "sent"
    FAILED = "failed"
    PENDING = "pending"


class Enrichment(BaseModel):
    """Enrichment data added by LiteLLM."""

    expanded_description: str = Field(description="2-3 sentence plain-language explanation")
    affected_products: list[str] = Field(default_factory=list, description="Known affected product patterns")
    detection_rules: str = Field(default="", description="Sigma-formatted detection rule")
    remediation: str = Field(default="", description="Specific remediation steps")
    enrichment_model: str | None = Field(default=None, description="Model used for enrichment")
    enrichment_error: str | None = Field(default=None, description="Error message if enrichment failed")
    enrichment_attempts: int = Field(default=0, description="Number of enrichment attempts")


class Finding(BaseModel):
    """A vulnerability finding from an upstream source."""

    id: str = Field(default_factory=lambda: str(uuid4()), description="UUID primary key")
    cve_id: str = Field(max_length=20, description="CVE identifier (e.g. CVE-2024-12345)")
    title: str = Field(max_length=500, description="Short title")
    severity: FindingSeverity = Field(description="Severity level")
    cvss_score: float | None = Field(default=None, ge=0.0, le=10.0, description="CVSS score 0.0-10.0")
    cvss_vector: str | None = Field(default=None, max_length=200, description="CVSS vector string")
    cwe_id: str | None = Field(default=None, max_length=20, description="CWE identifier")
    description: str | None = Field(default=None, description="Full description")
    source: FindingSource = Field(description="Source of the finding")
    references: list[str] = Field(default_factory=list, description="List of reference URLs")
    tags: list[str] = Field(default_factory=list, description="List of tags")
    created_at: datetime = Field(default_factory=datetime.utcnow, description="When ingested")
    enriched_at: datetime | None = Field(default=None, description="When enrichment ran")
    enrichment: Enrichment | None = Field(default=None, description="Enrichment data from LiteLLM")

    @field_validator("cve_id", mode="before")
    @classmethod
    def normalize_cve_id(cls, v: str) -> str:
        """Normalize CVE ID to uppercase."""
        if isinstance(v, str):
            v = v.strip().upper()
            if not v.startswith("CVE-"):
                v = "CVE-" + v
        return v

    @field_validator("cvss_score", mode="before")
    @classmethod
    def normalize_cvss(cls, v: Any) -> float | None:
        """Normalize CVSS score."""
        if v is None:
            return None
        if isinstance(v, str):
            v = v.strip()
            if not v:
                return None
        return float(v)

    model_config = {
        "str_strip_whitespace": True,
        "json_schema_extra": {
            "example": {
                "id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                "cve_id": "CVE-2024-12345",
                "title": "Remote Code Execution in ExamplePackage",
                "severity": "CRITICAL",
                "cvss_score": 9.8,
                "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                "cwe_id": "CWE-78",
                "description": "A remote code execution vulnerability...",
                "source": "NVD",
                "references": ["https://nvd.nist.gov/vuln/detail/CVE-2024-12345"],
                "tags": ["RCE", "python", "example-package"],
                "created_at": "2024-01-15T10:30:00Z",
                "enriched_at": None,
            }
        },
    }


class FindingCreate(Finding):
    """Payload for creating a new finding (used in ingest)."""

    pass


class FindingListResponse(BaseModel):
    """Paginated list of findings."""

    findings: list[Finding] = Field(description="List of findings")
    total: int = Field(description="Total count matching query")
    limit: int = Field(description="Page size limit")
    offset: int = Field(description="Offset into results")


class Alert(BaseModel):
    """An alert record tracking delivery attempts."""

    id: str = Field(default_factory=lambda: str(uuid4()), description="UUID primary key")
    finding_id: str = Field(description="FK to findings table")
    channel: AlertChannel = Field(description="Delivery channel")
    status: AlertStatus = Field(default=AlertStatus.PENDING, description="Delivery status")
    error: str | None = Field(default=None, description="Error message if failed")
    sent_at: datetime | None = Field(default=None, description="When alert was sent")
    created_at: datetime = Field(default_factory=datetime.utcnow, description="When alert record created")

    model_config = {
        "json_schema_extra": {
            "example": {
                "id": "b2c3d4e5-f6a7-8901-bcde-f12345678901",
                "finding_id": "a1b2c3d4-e5f6-7890-abcd-ef1234567890",
                "channel": "telegram",
                "status": "sent",
                "error": None,
                "sent_at": "2024-01-15T11:00:00Z",
                "created_at": "2024-01-15T11:00:00Z",
            }
        },
    }


class AlertListResponse(BaseModel):
    """Paginated list of alerts."""

    alerts: list[Alert] = Field(description="List of alerts")
    total: int = Field(description="Total count matching query")


class IngestPayload(BaseModel):
    """Bulk ingest payload from n8n pipelines."""

    findings: list[FindingCreate] = Field(description="List of findings to ingest")
    source: FindingSource = Field(description="Source these findings came from")


class IngestResponse(BaseModel):
    """Result of an ingest operation."""

    ingested: int = Field(description="Number of new findings ingested")
    skipped: int = Field(description="Number of duplicate findings skipped")
    errors: list[str] = Field(default_factory=list, description="Error messages")


class TestAlertRequest(BaseModel):
    """Request to send a test alert."""

    channel: AlertChannel = Field(default=AlertChannel.TELEGRAM, description="Channel to test")
    test_message: str = Field(
        default="🛡️ Argus Test Alert — This is a test message from your Argus Security Intelligence Platform.",
        description="Test message content",
    )


class TestAlertResponse(BaseModel):
    """Response from a test alert."""

    status: Literal["sent", "failed"] = Field(description="Delivery status")
    alert_id: str = Field(description="ID of the created alert record")
    error: str | None = Field(default=None, description="Error message if failed")


class HealthResponse(BaseModel):
    """Health check response."""

    status: Literal["healthy", "degraded", "unhealthy"] = Field(description="Overall health status")
    timestamp: datetime = Field(default_factory=datetime.utcnow, description="Current server time")
    version: str = Field(default="1.0.0", description="Argus version")
    checks: dict[str, str] = Field(
        default_factory=dict,
        description="Individual component check results",
    )

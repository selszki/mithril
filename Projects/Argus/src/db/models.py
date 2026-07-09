"""ARGUS database models (SQLAlchemy ORM)."""

from datetime import datetime

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    DateTime,
    Enum,
    Index,
    Integer,
    String,
    Text,
    DECIMAL,
    Column,
)
from sqlalchemy.orm import DeclarativeBase


class Base(DeclarativeBase):
    pass


class Finding(Base):
    __tablename__ = "findings"

    id = Integer(primary_key=True, autoincrement=True)
    cve_id = String(32, primary_key=True)
    source = Enum("nvd", "ghsa", "osv", "cisa_kev", "epss", "manual", name="feed_source_enum")
    severity = Enum("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", name="severity_enum")
    cvss_score = Column(DECIMAL(3, 1), nullable=True)
    cvss_vector = String(128)
    title = String(512)
    description = Text()
    published_at = DateTime(timezone=True)
    modified_at = DateTime(timezone=True)
    references = JSON()
    cpe = JSON()
    enriched = Boolean(default=False)
    enrichment_summary = Text()
    enrichment_indicators = JSON()
    created_at = DateTime(timezone=True, default=datetime.utcnow)
    updated_at = DateTime(timezone=True, default=datetime.utcnow, onupdate=datetime.utcnow)

    __table_args__ = (
        Index("idx_findings_source", "source"),
        Index("idx_findings_severity", "severity"),
        Index("idx_findings_published_at", "published_at"),
        Index("idx_findings_enriched", "enriched"),
    )


class Alert(Base):
    __tablename__ = "alerts"

    id = Integer(primary_key=True, autoincrement=True)
    cve_id = String(32)
    channel = Enum("telegram", "email", name="alert_channel_enum")
    severity = Enum("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", name="severity_enum")
    status = Enum("sent", "rate_limited", "deduplicated", "failed", name="alert_status_enum")
    error_message = Text()
    created_at = DateTime(timezone=True, default=datetime.utcnow)

    __table_args__ = (
        Index("idx_alerts_cve_id", "cve_id"),
        Index("idx_alerts_channel", "channel"),
        Index("idx_alerts_status", "status"),
        Index("idx_alerts_created_at", "created_at"),
    )


class AlertDedup(Base):
    __tablename__ = "alert_dedup"

    cve_id = String(32, primary_key=True)
    severity = Enum("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", name="severity_enum")
    last_alerted_at = DateTime(timezone=True)
    channels_notified = JSON()
    created_at = DateTime(timezone=True, default=datetime.utcnow)
    updated_at = DateTime(timezone=True, default=datetime.utcnow, onupdate=datetime.utcnow)


class AlertRateLimit(Base):
    __tablename__ = "alert_rate_limit"

    id = BigInteger(primary_key=True, autoincrement=True)
    severity = Enum("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", name="severity_enum")
    window_start = DateTime(timezone=True)
    alert_count = Integer()
    created_at = DateTime(timezone=True, default=datetime.utcnow)

    __table_args__ = (Index("idx_rate_limit_severity_window", "severity", "window_start"),)

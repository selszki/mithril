#!/usr/bin/env python3
"""
Sentinel Shared Models
OCSF-compliant event schemas and shared utilities.
OCSF: Open Cybersecurity Schema Framework — vendor-neutral normalization.
"""
from datetime import datetime
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field
from pydantic.config import ConfigDict


# ── OCSF Core Enums ──────────────────────────────────────────────────────────

class OCSFClassUID(int, Enum):
    """OCSF event class UID mappings."""
    # Authentication
    ACCOUNT_CHANGE = 1001
    AUTHENTICATION = 1002
    AUTHENTICATION_VULNERABILITY = 1003
    AUTHORIZATION = 1004
    # Network
    NETWORK_ACTIVITY = 2001
    NETWORK_CONNECTION = 2002
    PORT_SCAN = 2003
    HTTP_REQUEST = 2004
    DNS_REQUEST = 2005
    # File
    FILE_ACTIVITY = 3001
    FILE_CREATION = 3002
    FILE_DELETION = 3003
    FILE_MODIFICATION = 3004
    # Process
    PROCESS_ACTIVITY = 4001
    PROCESS_CREATION = 4002
    PROCESS_TERMINATION = 4003
    # Email
    EMAIL_ACTIVITY = 5001
    EMAIL_FILE = 5002
    EMAIL_URL = 5003
    # Security
    SECURITY_ALERT = 6001
    VULNERABILITY = 6002
    INCIDENT = 6003


class OCSFType(int, Enum):
    """OCSF category type."""
    ACCOUNT = 1
    AUTHENTICATION = 2
    AUTHORIZATION = 3
    NETWORK = 4
    FILE = 5
    PROCESS = 6
    SECURITY = 7
    APPLICATION = 8
    EMAIL = 9
    CLOUD = 10
    CONFIGURATION = 11


class Severity(int, Enum):
    UNKNOWN = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4
    FATAL = 5


class LogSourceType(str, Enum):
    AUDITD = "auditd"
    OSQUERY = "osquery"
    SYSMON = "sysmon"
    WINEVENT = "winevent"
    NGINX = "nginx"
    APACHE = "apache"
    CADDY = "caddy"
    CLOUDFLARE = "cloudflare"
    AWS_CLOUDTRAIL = "aws_cloudtrail"
    GITHUB_AUDIT = "github_audit"
    POSTGRESQL = "postgresql"
    MYSQL = "mysql"
    NEXTCLOUD = "nextcloud"
    MATTERMOST = "mattermost"
    SYSLOG = "syslog"
    CUSTOM = "custom"


# ── OCSF Event Model ──────────────────────────────────────────────────────────

class Actor(BaseModel):
    """OCSF actor (user, service, or system that initiated the activity)."""
    id: Optional[str] = None
    name: Optional[str] = None
    type: Optional[str] = None  # user, service, system
    ip: Optional[str] = None
    email: Optional[str] = None
    credential_uid: Optional[str] = None
    session_uid: Optional[str] = None
    agent: Optional[str] = None  # user agent string


class Object(BaseModel):
    """OCSF object (the target of the activity)."""
    id: Optional[str] = None
    name: Optional[str] = None
    type: Optional[str] = None
    path: Optional[str] = None
    size: Optional[int] = None
    permission: Optional[str] = None
    owner: Optional[str] = None
    metadata: Optional[dict] = None


class NetworkEndpoint(BaseModel):
    """Source or destination of network activity."""
    port: Optional[int] = None
    ip: Optional[str] = None
    hostname: Optional[str] = None
    service: Optional[str] = None
    protocol: Optional[str] = None


class OCSFEvent(BaseModel):
    """
    Normalized OCSF event — vendor-neutral security event representation.
    All collector outputs are normalized to this schema before storage.
    """
    # Required fields
    uid: str                          # unique event ID
    record_index: int                # ordering index within batch
    time: datetime                   # event occurrence time (UTC)

    # Classification
    category_uid: int                 # OCSF category
    class_uid: int                   # OCSF event class
    severity_id: int                 # OCSF severity (0-5)

    # Identifiers
    source: str                      # log source name (e.g. "prodnginx01")
    source_name: str                 # source hostname
    source_type: str                 # LogSourceType value
    source_module: str               # collector module name

    # Event-specific
    event_type: str                  # original event type string
    status: str = "unknown"         # success, failure, unknown
    status_code: Optional[str] = None
    severity: str                    # human-readable severity

    # Actor & Object
    actor: Optional[Actor] = None
    object: Optional[Object] = None

    # Network
    src_endpoint: Optional[NetworkEndpoint] = None
    dst_endpoint: Optional[NetworkEndpoint] = None
    connection_uid: Optional[str] = None
    direction: Optional[str] = None  # inbound, outbound, unknown

    # Email
    email: Optional[dict] = None     # {subject, from, to, cc}

    # Raw
    raw_data: str = ""              # original log line
    raw_tags: list[str] = []         # source-specific tags

    # Metadata
    product: str = "Sentinel"
    product_version: str = "0.1.0"
    profile: str = "MITHRIL-Sentinel"

    model_config = ConfigDict()


# ── Alert Models ────────────────────────────────────────────────────────────────

class AlertStatus(str, Enum):
    OPEN = "open"
    ACKNOWLEDGED = "acknowledged"
    RESOLVED = "resolved"
    SUPPRESSED = "suppressed"


class DetectionRule(BaseModel):
    id: str
    name: str
    description: str
    severity: str  # low, medium, high, critical
    tags: list[str] = []
    status: str = "test"  # test, stable, deprecated
    sigma_rule: str = ""  # Sigma YAML content
    mitre_tactics: list[str] = []
    mitre_techniques: list[str] = []
    created_at: Optional[datetime] = None
    updated_at: Optional[datetime] = None


class Alert(BaseModel):
    id: int
    rule_id: str
    rule_name: str
    severity: str
    message: str
    status: AlertStatus
    created_at: datetime
    first_event_time: datetime
    last_event_time: datetime
    event_count: int
    source_count: int
    actor_count: int
    tags: list[str] = []
    mitre_tactics: list[str] = []
    events: list[str] = []  # event UIDs


class AlertTimelineEntry(BaseModel):
    """A single event in an alert's correlation timeline."""
    event_uid: str
    time: datetime
    event_type: str
    actor_name: Optional[str] = None
    actor_ip: Optional[str] = None
    object_name: Optional[str] = None
    severity: str
    description: str


# ── Source Models ─────────────────────────────────────────────────────────────

class LogSource(BaseModel):
    name: str
    type: LogSourceType
    host: str
    status: str = "active"  # active, paused, error
    last_seen: Optional[datetime] = None
    events_received: int = 0
    labels: dict = Field(default_factory=dict)

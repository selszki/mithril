from pydantic import BaseModel, Field
from datetime import datetime
from typing import Optional
from enum import Enum

class Product(str, Enum):
    GHOSTOUT = "ghostout"
    CODEHUNTER = "codehunter"
    REDFLAG = "redflag"
    WARDEN = "warden"
    CIPHERGATE = "ciphergate"
    STEALTHROUTE = "stealthroute"
    SENTINEL = "sentinel"
    PASSKEYVAULT = "passkeyvault"

class AlertSeverity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

class AlertSource(str, Enum):
    REDFLAG = "redflag"
    CODEHUNTER = "codehunter"
    WARDEN = "warden"
    GHOSTOUT = "ghostout"
    SENTINEL = "sentinel"
    MANUAL = "manual"

class AlertStatus(str, Enum):
    OPEN = "OPEN"
    ACKNOWLEDGED = "ACKNOWLEDGED"
    INVESTIGATING = "INVESTIGATING"
    RESOLVED = "RESOLVED"
    DISMISSED = "DISMISSED"

class Alert(BaseModel):
    id: str
    user_id: str
    product: Product
    source: AlertSource
    severity: AlertSeverity
    status: AlertStatus = AlertStatus.OPEN
    title: str
    description: str
    raw: dict = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)
    linked_alert_ids: list[str] = Field(default_factory=list)
    dismissed: bool = False
    resolved_at: Optional[datetime] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)
    updated_at: datetime = Field(default_factory=datetime.utcnow)

class AlertCreate(BaseModel):
    product: Product
    source: AlertSource
    severity: AlertSeverity
    title: str
    description: str
    raw: dict = Field(default_factory=dict)
    tags: list[str] = Field(default_factory=list)

class AlertUpdate(BaseModel):
    status: Optional[AlertStatus] = None
    dismissed: Optional[bool] = None
    severity: Optional[AlertSeverity] = None

class CorrelationRule(BaseModel):
    id: str
    user_id: str
    name: str
    description: str
    conditions: list[dict]
    condition_logic: str = "AND"  # AND or OR
    severity: AlertSeverity
    action: str = "CREATE_LINKED_ALERT"
    enabled: bool = True
    created_at: datetime = Field(default_factory=datetime.utcnow)

class AuditLog(BaseModel):
    id: str
    user_id: str
    action: str
    product: Optional[Product] = None
    resource_type: str
    resource_id: str
    metadata: dict = Field(default_factory=dict)
    ip_address: Optional[str] = None
    user_agent: Optional[str] = None
    created_at: datetime = Field(default_factory=datetime.utcnow)

class NotificationChannel(str, Enum):
    EMAIL = "email"
    SMS = "sms"
    TELEGRAM = "telegram"
    WEBHOOK = "webhook"

class NotificationConfig(BaseModel):
    user_id: str
    channel: NotificationChannel
    address: str  # email, phone, telegram ID, webhook URL
    severity_filter: list[AlertSeverity] = Field(default_factory=list)
    product_filter: list[Product] = Field(default_factory=list)
    enabled: bool = True
    created_at: datetime = Field(default_factory=datetime.utcnow)

class ProductStatus(BaseModel):
    product: Product
    connected: bool
    last_seen: Optional[datetime] = None
    events_today: int = 0
    alerts_open: int = 0

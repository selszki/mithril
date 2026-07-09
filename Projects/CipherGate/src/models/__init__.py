#!/usr/bin/env python3
"""
CipherGate Shared Models
MPC-based crypto inheritance — service NEVER holds keys.
"""
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
from pydantic import BaseModel, Field, field_validator
import hashlib


# ── Enums ──────────────────────────────────────────────────────────────────────

class Chain(str, Enum):
    ETHEREUM = "ethereum"
    ARBITRUM = "arbitrum"
    BASE = "base"
    SOLANA = "solana"


class WalletStatus(str, Enum):
    PENDING_SETUP = "pending_setup"
    ACTIVE = "active"
    MISSING_CHECKIN = "missing_checkin"
    GRACE_PERIOD = "grace_period"
    RELEASING = "releasing"
    RELEASED = "released"


class CheckInStatus(str, Enum):
    OK = "ok"
    WARNING = "warning"      # approaching grace period
    MISSED = "missed"        # past deadline
    TRIGGERED = "triggered"  # grace period over, releasing


class RecoveryStatus(str, Enum):
    AVAILABLE = "available"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    EXPIRED = "expired"


# ── Core Models ────────────────────────────────────────────────────────────────

class Recipient(BaseModel):
    address: str
    chain: Chain = Chain.ETHEREUM
    percentage: float = Field(ge=0, le=100)
    label: str = ""
    conditions: str = ""  # e.g. "only if balance > 1 ETH"

    @field_validator("address")
    @classmethod
    def validate_address(cls, v: str) -> str:
        if v.startswith("0x") and len(v) != 42:
            raise ValueError("Invalid Ethereum address")
        return v

    @field_validator("percentage")
    @classmethod
    def validate_percentage(cls, v: float) -> float:
        if v <= 0:
            raise ValueError("Percentage must be positive")
        return v


class WalletConfig(BaseModel):
    chain: Chain = Chain.ARBITRUM
    contract_address: Optional[str] = None
    checkin_interval_days: int = Field(default=30, ge=1, le=365)
    grace_period_days: int = Field(default=7, ge=1, le=30)
    inheritance_delay_days: int = Field(default=30, ge=0, le=365)
    emergency_contacts: list[str] = Field(default_factory=list)
    auto_recovery_enabled: bool = True
    checkin_interval_hours: int = 1440  # computed: days * 24
    grace_period_hours: int = 168  # computed: days * 24


class CheckIn(BaseModel):
    wallet_id: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    next_deadline: datetime
    status: CheckInStatus = CheckInStatus.OK
    encrypted_payload_hash: str = ""  # SHA-256 of client-encrypted payload
    client_provided_deadline: datetime  # client declares when they'll check in next

    @property
    def is_overdue(self) -> bool:
        return datetime.now(timezone.utc) > self.next_deadline

    @property
    def days_until_deadline(self) -> int:
        delta = self.next_deadline - datetime.now(timezone.utc)
        return delta.days


class Wallet(BaseModel):
    id: str
    user_id: str = ""
    label: str = ""
    address: str = ""  # Ethereum-style address (0x...)
    chain: Chain = Chain.ARBITRUM
    status: WalletStatus = WalletStatus.PENDING_SETUP
    config: WalletConfig = Field(default_factory=WalletConfig)
    recipients: list[Recipient] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    last_checkin: Optional[datetime] = None
    next_deadline: Optional[datetime] = None
    next_checkin_deadline: Optional[datetime] = None  # alias for next_deadline
    checkin_grace_ends: Optional[datetime] = None
    released_at: Optional[datetime] = None
    mpc_session_id: Optional[str] = None  # MPC key ceremony ID
    webauthn_credential_id: Optional[str] = None  # hardware key enrollment

    @property
    def is_active(self) -> bool:
        return self.status == WalletStatus.ACTIVE

    @property
    def checkin_status(self) -> CheckInStatus:
        if not self.next_deadline:
            return CheckInStatus.MISSED
        now = datetime.now(timezone.utc)
        if self.checkin_grace_ends and now > self.checkin_grace_ends:
            return CheckInStatus.TRIGGERED
        if now > self.next_deadline:
            return CheckInStatus.MISSED
        days_left = (self.next_deadline - now).days
        if days_left <= 3:
            return CheckInStatus.WARNING
        return CheckInStatus.OK

    @property
    def total_recipient_percentage(self) -> float:
        return sum(r.percentage for r in self.recipients)

    @property
    def is_recipient_split_valid(self) -> bool:
        return self.total_recipient_percentage <= 100.0


class CheckInProof(BaseModel):
    """
    Zero-knowledge proof of life.
    Server only stores a hash — never sees the plaintext check-in content.
    Client encrypts then hashes; server verifies hash matches + timestamp is recent.
    """
    wallet_id: str
    encrypted_payload_hash: str  # SHA-256 of encrypted but opaque payload
    deadline_timestamp: int  # Unix timestamp of next promised check-in
    signature: str = ""  # optional: WebAuthn assertion
    submitted_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))


class RecoverySession(BaseModel):
    id: str
    wallet_id: str
    initiator: str  # user_id or "contract"
    status: RecoveryStatus = RecoveryStatus.AVAILABLE
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None
    expires_at: datetime
    shard_holders: dict[str, bool] = Field(default_factory=dict)  # "user": False, "mithril": False, "hardware": False
    new_recipients: list[Recipient] = Field(default_factory=list)  # updated recipient list for recovery


class InheritanceEvent(BaseModel):
    """Audit log of inheritance-related events."""
    id: str
    wallet_id: str
    event_type: str  # checkin, missed, released, recovered, recipient_updated
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    details: dict = Field(default_factory=dict)
    tx_hash: Optional[str] = None  # blockchain transaction if applicable

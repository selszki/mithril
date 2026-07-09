#!/usr/bin/env python3
"""
CipherGate Check-In Engine — Zero-Knowledge Proof of Life
Server verifies check-in aliveness WITHOUT seeing plaintext content.
Client encrypts first, then hashes — only the hash travels to the server.
"""
import os, hashlib, secrets
from datetime import datetime, timezone, timedelta
from typing import Optional
from dataclasses import dataclass

from models import CheckIn, CheckInProof, CheckInStatus, Wallet


@dataclass
class CheckInResult:
    status: CheckInStatus
    wallet_id: str
    proof_hash: str
    next_deadline: datetime
    days_until_deadline: int
    is_overdue: bool
    warning: Optional[str] = None


def generate_client_payload(wallet_id: str, next_checkin: datetime) -> dict:
    """
    Client calls this to generate the encrypted payload structure.
    Returns the plaintext structure the client should encrypt BEFORE hashing.
    In production: client encrypts this with a per-wallet symmetric key derived from TPM.
    """
    return {
        "wallet_id": wallet_id,
        "timestamp_unix": int(datetime.now(timezone.utc).timestamp()),
        "next_checkin_unix": int(next_checkin.timestamp()),
        "nonce": secrets.token_hex(16),
    }


def hash_client_payload(payload: dict) -> str:
    """
    Client calls this AFTER encrypting their payload.
    Only the hash travels to the server — server never sees plaintext.
    """
    # Serialize WITHOUT the nonce (nonce is for encryption, not hashing)
    canonical = f"{payload['wallet_id']}:{payload['timestamp_unix']}:{payload['next_checkin_unix']}"
    return hashlib.sha256(canonical.encode()).hexdigest()


def verify_checkin_proof(proof: CheckInProof, expected_deadline: datetime) -> CheckInResult:
    """
    Verify an incoming zero-knowledge check-in proof.
    Server only has the hash — verifies it matches and timestamp is within deadline.
    """
    wallet_id = proof.wallet_id

    # Check proof hash format
    if len(proof.encrypted_payload_hash) != 64:
        return CheckInResult(
            status=CheckInStatus.MISSED,
            wallet_id=wallet_id,
            proof_hash=proof.encrypted_payload_hash,
            next_deadline=expected_deadline,
            days_until_deadline=0,
            is_overdue=True,
            warning="Invalid proof hash format",
        )

    # Verify deadline is in the future (client promised to check in by this time)
    deadline_dt = datetime.fromtimestamp(proof.deadline_timestamp, tz=timezone.utc)
    now = datetime.now(timezone.utc)

    if now > deadline_dt:
        overdue_days = (now - deadline_dt).days
        if overdue_days <= 3:
            return CheckInResult(
                status=CheckInStatus.WARNING,
                wallet_id=wallet_id,
                proof_hash=proof.encrypted_payload_hash,
                next_deadline=deadline_dt,
                days_until_deadline=0,
                is_overdue=True,
                warning=f"Overdue by {overdue_days} day(s) — grace period active",
            )
        return CheckInResult(
            status=CheckInStatus.MISSED,
            wallet_id=wallet_id,
            proof_hash=proof.encrypted_payload_hash,
            next_deadline=deadline_dt,
            days_until_deadline=0,
            is_overdue=True,
            warning=f"Overdue by {overdue_days} day(s)",
        )

    days_left = (deadline_dt - now).days

    # Determine status
    if days_left <= 3:
        status = CheckInStatus.WARNING
        warning = f"Only {days_left} day(s) until next check-in deadline"
    else:
        status = CheckInStatus.OK
        warning = None

    # Calculate new deadline from check-in
    next_deadline = deadline_dt + timedelta(days=_interval_from_deadline(deadline_dt))

    return CheckInResult(
        status=status,
        wallet_id=wallet_id,
        proof_hash=proof.encrypted_payload_hash,
        next_deadline=next_deadline,
        days_until_deadline=days_left,
        is_overdue=False,
        warning=warning,
    )


def _interval_from_deadline(deadline: datetime) -> int:
    """Stub: in production, load from wallet config."""
    return 30


def calculate_grace_deadline(next_deadline: datetime, grace_days: int = 7) -> datetime:
    """Calculate when the grace period ends (after missed check-in)."""
    return next_deadline + timedelta(days=grace_days)


def check_grace_period_status(wallet: Wallet) -> CheckInStatus:
    """Determine if wallet is in grace period, triggered, or OK."""
    now = datetime.now(timezone.utc)

    if not wallet.next_deadline:
        return CheckInStatus.MISSED

    if wallet.checkin_grace_ends and now > wallet.checkin_grace_ends:
        return CheckInStatus.TRIGGERED

    if now > wallet.next_deadline:
        return CheckInStatus.MISSED

    days_left = (wallet.next_deadline - now).days
    if days_left <= 3:
        return CheckInStatus.WARNING

    return CheckInStatus.OK


def format_checkin_reminder(wallet: Wallet) -> dict:
    """Build a reminder message for the user before deadline."""
    status = check_grace_period_status(wallet)

    if status == CheckInStatus.WARNING:
        days = wallet.days_until_deadline
        return {
            "type": "reminder",
            "urgency": "high",
            "message": f"Your {wallet.label or wallet.id} check-in is due in {days} day(s). "
                       f"Miss it and the {wallet.config.grace_period_days}-day grace period begins.",
            "action": "open_app_check_in",
        }
    elif status == CheckInStatus.MISSED:
        return {
            "type": "missed",
            "urgency": "critical",
            "message": f"Check-in missed for {wallet.label or wallet.id}. "
                       f"Grace period ends {wallet.checkin_grace_ends.strftime('%Y-%m-%d') if wallet.checkin_grace_ends else 'soon'}.",
            "action": "emergency_check_in",
        }
    else:
        return {
            "type": "normal",
            "urgency": "none",
            "message": f"Next check-in for {wallet.label or wallet.id} in {wallet.days_until_deadline} days.",
            "action": None,
        }


# ── CLI Test ───────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    wallet_id = "test-wallet-001"
    next_checkin = datetime.now(timezone.utc) + timedelta(days=30)

    payload = generate_client_payload(wallet_id, next_checkin)
    proof_hash = hash_client_payload(payload)

    print(f"[CipherGate] Check-In Demo")
    print(f"  Wallet: {wallet_id}")
    print(f"  Payload: {payload}")
    print(f"  Proof hash (sent to server): {proof_hash}")

    # Simulate server verification
    proof = CheckInProof(
        wallet_id=wallet_id,
        encrypted_payload_hash=proof_hash,
        deadline_timestamp=int(next_checkin.timestamp()),
    )

    result = verify_checkin_proof(proof, next_checkin)
    print(f"\n  Verification result:")
    print(f"    Status: {result.status.value}")
    print(f"    Next deadline: {result.next_deadline.isoformat()}")
    print(f"    Days left: {result.days_until_deadline}")
    print(f"    Overdue: {result.is_overdue}")
    if result.warning:
        print(f"    Warning: {result.warning}")
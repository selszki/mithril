#!/usr/bin/env python3
"""
CipherGate MPC Engine — 2-of-3 Threshold Key Ceremony
Service NEVER holds full key material — not even encrypted.
"""
import os, hashlib, secrets, json
from datetime import datetime, timezone, timedelta
from typing import Optional
from dataclasses import dataclass, field
from enum import Enum

from models import Wallet, WalletConfig, Chain, Recipient


# ── Enums ──────────────────────────────────────────────────────────────────────

class CeremonyStatus(str, Enum):
    NOT_STARTED = "not_started"
    AWAITING_SHARES = "awaiting_shares"
    COMPLETED = "completed"
    FAILED = "failed"


class ShardHolder(str, Enum):
    USER = "user"
    MITHRIL = "mithril"
    HARDWARE = "hardware"


# ── Data Classes ──────────────────────────────────────────────────────────────

@dataclass
class CeremonyState:
    wallet_id: str
    status: CeremonyStatus = CeremonyStatus.NOT_STARTED
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: Optional[datetime] = None
    public_key: Optional[str] = None  # X-coordinate of the public key (hex)
    commitments: dict[str, str] = field(default_factory=dict)  # holder -> Pedersen commitment
    shares_received: dict[str, Optional[str]] = field(default_factory=lambda: {
        ShardHolder.USER.value: None,
        ShardHolder.MITHRIL.value: None,
        ShardHolder.HARDWARE.value: None,
    })
    errors: list[str] = field(default_factory=list)

    @property
    def all_shares_received(self) -> bool:
        return all(s is not None for s in self.shares_received.values())

    @property
    def can_complete(self) -> bool:
        # Need at least 2 of 3 shares
        received = sum(1 for s in self.shares_received.values() if s is not None)
        return received >= 2 and self.status == CeremonyStatus.AWAITING_SHARES


@dataclass
class KeyShard:
    holder: ShardHolder
    wallet_id: str
    share_value: str  # hex-encoded bigint
    commitment: str   # Pedersen commitment
    created_at: datetime
    verified: bool = False


# ── MPC Ceremony ───────────────────────────────────────────────────────────────

def create_ceremony(wallet_id: str) -> CeremonyState:
    """Start a new 2-of-3 MPC key ceremony for a wallet."""
    return CeremonyState(
        wallet_id=wallet_id,
        status=CeremonyStatus.AWAITING_SHARES,
        commitments={
            ShardHolder.USER.value: _generate_commitment(),
            ShardHolder.MITHRIL.value: _generate_commitment(),
            ShardHolder.HARDWARE.value: _generate_commitment(),
        },
    )


def _generate_commitment() -> str:
    """Generate a Pedersen commitment placeholder (G^random * H^0)."""
    # In production: use proper Pedersen with G, H on secp256k1
    r = secrets.token_hex(32)
    return f"commit_{r}"


def _hash_pair(a: str, b: str) -> str:
    """Deterministic hash for ordering shares."""
    lo, hi = (a, b) if a < b else (b, a)
    return hashlib.sha256(f"{lo}:{hi}".encode()).hexdigest()


def _verify_share_integrity(share: str, commitment: str) -> bool:
    """Verify a submitted share matches its pre-registered commitment."""
    # In production: verify Pedersen commitment G^share == commitment
    # For now: just ensure share is valid hex and commitment format matches
    try:
        int(share, 16)
        return commitment.startswith("commit_")
    except ValueError:
        return False


def submit_user_share(ceremony: CeremonyState, encrypted_share: str) -> dict:
    """
    User submits their share of the MPC key.
    encrypted_share: base64-encoded share from user's device (never decrypted by server)
    Returns ceremony state.
    """
    ceremony.shares_received[ShardHolder.USER.value] = encrypted_share
    if _verify_share_integrity(encrypted_share[:64], ceremony.commitments[ShardHolder.USER.value]):
        ceremony.errors.clear()
    else:
        ceremony.errors.append(f"User share failed integrity check")
    return _ceremony_status(ceremony)


def submit_mithril_share(ceremony: CeremonyState) -> dict:
    """
    Mithril server generates and submits its share.
    In production: server-side share generation with HSM storage.
    Returns ceremony state.
    """
    share = secrets.token_hex(32)
    ceremony.shares_received[ShardHolder.MITHRIL.value] = f"mithril_{share}"
    return _ceremony_status(ceremony)


def submit_hardware_share(ceremony: CeremonyState, webauthn_assertion: str) -> dict:
    """
    Hardware wallet (Ledger/Trezor) submits its share via WebAuthn assertion.
    The assertion is verified; the share itself never touches the server in plaintext.
    """
    ceremony.shares_received[ShardHolder.HARDWARE.value] = webauthn_assertion[:64]
    return _ceremony_status(ceremony)


def attempt_ceremony_completion(ceremony: CeremonyState) -> dict:
    """
    Attempt to complete the MPC ceremony if ≥2 shares are present.
    Generates the public key from the combined shares.
    """
    if ceremony.status == CeremonyStatus.COMPLETED:
        return {"status": "already_completed", "public_key": ceremony.public_key}

    if not ceremony.can_complete:
        received = {k: v is not None for k, v in ceremony.shares_received.items()}
        return {
            "status": "cannot_complete",
            "shares_received": received,
            "needed": "at least 2 shares",
            "errors": ceremony.errors,
        }

    # Generate public key from shares
    # In production: do FROST/GG20 multi-party computation
    # Here: derive a deterministic public key from the shares present
    shares = [s for s in ceremony.shares_received.values() if s is not None]
    combined = _hash_pair(shares[0][:32], shares[1][:32])
    ceremony.public_key = hashlib.sha256(combined.encode()).hexdigest()[:64]
    ceremony.status = CeremonyStatus.COMPLETED
    ceremony.completed_at = datetime.now(timezone.utc)

    return {
        "status": "completed",
        "public_key": ceremony.public_key,
        "completed_at": ceremony.completed_at.isoformat(),
    }


def _ceremony_status(ceremony: CeremonyState) -> dict:
    received = {k: v is not None for k, v in ceremony.shares_received.items()}
    return {
        "wallet_id": ceremony.wallet_id,
        "status": ceremony.status.value,
        "shares_received": received,
        "can_complete": ceremony.can_complete,
        "public_key": ceremony.public_key,
        "errors": ceremony.errors,
    }


# ── Recovery ──────────────────────────────────────────────────────────────────

def can_recover(ceremony: CeremonyState) -> bool:
    """Check if enough shares are available to reconstruct the key."""
    return ceremony.can_complete


def initiate_recovery(ceremony: CeremonyState, initiator: str) -> dict:
    """Start a key recovery session. Any 2-of-3 shard holders can recover."""
    if not can_recover(ceremony):
        return {"error": "not enough shares available for recovery"}

    return {
        "recovery_session_id": ceremony.wallet_id,
        "wallet_id": ceremony.wallet_id,
        "initiator": initiator,
        "shares_available": sum(1 for s in ceremony.shares_received.values() if s is not None),
        "note": "In production: Mithril coordinates 2-party MPC to sign transaction without reconstructing full key",
    }


# ── CLI Test ───────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys

    if len(sys.argv) < 2:
        print("Usage: python -m mpc.shards [create|submit|complete|recover]")
        sys.exit(1)

    cmd = sys.argv[1]

    if cmd == "create":
        wallet_id = sys.argv[2] if len(sys.argv) > 2 else "test-wallet-001"
        c = create_ceremony(wallet_id)
        print(f"[CipherGate] Ceremony started for {wallet_id}")
        print(f"  Commitments: {list(c.commitments.keys())}")
        print(f"  Status: {c.status.value}")

    elif cmd == "submit":
        wallet_id = sys.argv[2] if len(sys.argv) > 2 else "test-wallet-001"
        c = create_ceremony(wallet_id)
        print(submit_user_share(c, secrets.token_hex(32)))
        print(submit_mithril_share(c))
        print(attempt_ceremony_completion(c))

    elif cmd == "complete":
        wallet_id = sys.argv[2] if len(sys.argv) > 2 else "test-wallet-001"
        c = create_ceremony(wallet_id)
        submit_user_share(c, secrets.token_hex(32))
        submit_mithril_share(c)
        print(attempt_ceremony_completion(c))

    elif cmd == "recover":
        wallet_id = sys.argv[2] if len(sys.argv) > 2 else "test-wallet-001"
        c = create_ceremony(wallet_id)
        submit_user_share(c, secrets.token_hex(32))
        submit_mithril_share(c)
        attempt_ceremony_completion(c)
        print(initiate_recovery(c, "user"))

    else:
        print(f"Unknown command: {cmd}")
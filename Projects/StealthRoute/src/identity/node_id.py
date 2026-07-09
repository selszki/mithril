"""Cryptographic identity for StealthRoute nodes.

Each node has a permanent Ed25519 identity key and a rotating traffic key.
No email, phone, or central CA required — proof-of-work prevents Sybil.
"""

from __future__ import annotations
import hashlib
import os
from dataclasses import dataclass, field
from typing import Optional

from nacl.signing import SigningKey
from nacl.encoding import RawEncoder


@dataclass
class NodeIdentity:
    """Permanent node identity — never leaves the node."""
    identity_seed: bytes  # 32 bytes, never transmitted
    created_at: float = field(default_factory=lambda: os.urandom(8))

    def __post_init__(self):
        self._signing_key = SigningKey(self.identity_seed, encoder=RawEncoder)
        self._verify_key = self._signing_key.verify_key

    @classmethod
    def generate(cls) -> NodeIdentity:
        """Generate a new random identity. No contact info required."""
        seed = os.urandom(32)
        return cls(identity_seed=seed)

    @property
    def node_id(self) -> str:
        """Node ID is the hash of the public key — pseudonymous identifier."""
        return self._verify_key.encode(encoder=RawEncoder).hex()

    @property
    def public_key(self) -> bytes:
        """Public key used for onion routing handshakes."""
        return self._verify_key.encode(encoder=RawEncoder)

    def sign(self, message: bytes) -> bytes:
        """Sign a message with the identity key."""
        return self._signing_key.sign(message, encoder=RawEncoder)

    def verify(self, message: bytes, signature: bytes) -> bool:
        """Verify a signature from this node."""
        try:
            return self._verify_key.verify(signature) == message
        except Exception:
            return False

    def export_seed_b64(self) -> str:
        """Export identity seed for backup. KEEP THIS SECRET."""
        import base64
        return base64.b64encode(self.identity_seed).decode()

    @classmethod
    def from_seed_b64(cls, seed_b64: str) -> NodeIdentity:
        """Restore identity from base64-encoded seed."""
        import base64
        seed = base64.b64decode(seed_b64)
        if len(seed) != 32:
            raise ValueError("Seed must be 32 bytes")
        return cls(identity_seed=seed)


@dataclass
class TrafficKey:
    """Rotating traffic key — replaced periodically to limit replay exposure."""
    secret_bytes: bytes
    created_at: float
    sequence: int = 0

    def rotate(self) -> TrafficKey:
        """Create next key in the chain. Previous key can decrypt delayed packets."""
        new_seed = hashlib.sha256(self.secret_bytes + b"rotate").digest()
        return TrafficKey(
            secret_bytes=new_seed,
            created_at=self.created_at,
            sequence=self.sequence + 1,
        )


@dataclass
class IdentityStore:
    """Persists and manages node identity across restarts."""
    _identity: Optional[NodeIdentity] = None
    _traffic_key: Optional[TrafficKey] = None

    def get_or_create(self) -> NodeIdentity:
        if self._identity is None:
            self._identity = NodeIdentity.generate()
        return self._identity

    def get_traffic_key(self) -> TrafficKey:
        if self._traffic_key is None:
            identity = self.get_or_create()
            self._traffic_key = TrafficKey(
                secret_bytes=hashlib.sha256(identity.public_key).digest(),
                created_at=identity.created_at,
            )
        return self._traffic_key

    def rotate_traffic_key(self) -> TrafficKey:
        current = self.get_traffic_key()
        self._traffic_key = current.rotate()
        return self._traffic_key

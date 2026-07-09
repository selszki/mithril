"""Onion routing — multi-hop encrypted traffic layers.

Traffic flows through 3 relay layers:
  Packet → Layer3( Layer2( Layer1( Packet, Pub1 ), Pub2 ), Pub3 )

Each relay only knows its predecessor and successor — not the full path.
"""

from __future__ import annotations
import hashlib
import hmac
import os
import time
from dataclasses import dataclass, field
from typing import Optional

from nacl.encoding import RawEncoder
from nacl.public import PublicKey, SealedBox


LAYER_COUNT = 3
NONCE_SIZE = 24
HEADER_SIZE = 40  # 32 pubkey + 8 nonce


@dataclass
class OnionLayer:
    """Single encrypted layer — only this relay can peel it."""
    encrypted_payload: bytes
    next_pubkey: Optional[bytes]  # None if this is the exit layer
    relay_id: str
    hop_index: int


@dataclass
class Circuit:
    """An established multi-hop circuit through the mesh."""
    circuit_id: str
    path: list[str]  # node_ids: [entry, relay1, relay2, exit]
    entry_node: str
    exit_node: str
    established_at: float = field(default_factory=lambda: os.urandom(8).hex())
    last_active: float = field(default_factory=time.time)

    def is_expired(self, max_age: float = 3600) -> bool:
        return time.time() - self.last_active > max_age


class OnionEncryptor:
    """Encrypt a packet with N onion layers."""

    def encrypt(self, payload: bytes, path_pubkeys: list[bytes]) -> bytes:
        """Encrypt payload through N layers. path_pubkeys[0] = entry, [-1] = exit.

        Each layer encrypts: inner_payload || next_pubkey
        so each relay can peel and know where to forward next.
        """
        if not path_pubkeys:
            return payload

        current = payload
        for i in range(len(path_pubkeys) - 1, -1, -1):
            pubkey_bytes = path_pubkeys[i][:32]
            next_pubkey = path_pubkeys[i - 1][:32] if i > 0 else b""
            layer_data = current + next_pubkey
            pk = PublicKey(pubkey_bytes, encoder=RawEncoder)
            sealed = SealedBox(pk)
            current = sealed.encrypt(layer_data, encoder=RawEncoder)

        return current

    def decrypt_layer(self, ciphertext: bytes, private_key_bytes: bytes) -> Optional[tuple[bytes, bytes]]:
        """Peel one onion layer. Returns (inner_payload, next_pubkey) or None on failure."""
        try:
            from nacl.private import PrivateKey
            sk_bytes = private_key_bytes[:32]
            sk = PrivateKey(sk_bytes, encoder=RawEncoder)
            sealed = SealedBox(sk)
            decrypted = sealed.decrypt(ciphertext, encoder=RawEncoder)
            if len(decrypted) < 32:
                return None
            inner = decrypted[:-32]
            next_pub = decrypted[-32:]
            return (inner, next_pub)
        except Exception:
            return None


class CircuitManager:
    """Manages onion circuits — creation, rotation, cleanup."""

    def __init__(self):
        self.circuits: dict[str, Circuit] = {}
        self._pending: dict[str, float] = {}  # circuit_id → created_at

    def create_circuit(self, circuit_id: str, path: list[str]) -> Circuit:
        """Create a new circuit. Path must be at least 2 nodes."""
        if len(path) < 2:
            raise ValueError("Circuit path must have at least 2 nodes")
        circuit = Circuit(
            circuit_id=circuit_id,
            path=path,
            entry_node=path[0],
            exit_node=path[-1],
        )
        self.circuits[circuit_id] = circuit
        return circuit

    def get_circuit(self, circuit_id: str) -> Optional[Circuit]:
        return self.circuits.get(circuit_id)

    def expire_stale(self, max_age: float = 3600) -> int:
        """Remove circuits inactive for max_age seconds. Returns count removed."""
        now = time.time()
        expired = [
            cid for cid, c in self.circuits.items()
            if now - c.last_active > max_age
        ]
        for cid in expired:
            del self.circuits[cid]
        return len(expired)

    def rotate_circuit(self, circuit_id: str) -> Optional[Circuit]:
        """Create replacement circuit with same entry/exit but new relays."""
        old = self.circuits.get(circuit_id)
        if not old or len(old.path) < 3:
            return None
        new_path = [old.path[0]] + old.path[1:-1] + [old.path[-1]]
        new_id = os.urandom(16).hex()
        return self.create_circuit(new_id, new_path)

    def get_active_circuits(self) -> list[Circuit]:
        """Return all non-expired circuits."""
        now = time.time()
        return [
            c for c in self.circuits.values()
            if now - c.last_active <= 3600
        ]

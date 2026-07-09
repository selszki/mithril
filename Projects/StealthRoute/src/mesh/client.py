"""Mesh client — WireGuard-inspired overlay with onion routing.

Manages the local TUN interface, wire up DHT discovery, circuit creation,
and obfuscation. This is the core StealthRoute node process.
"""

from __future__ import annotations
import asyncio
import json
import os
import struct
import time
from dataclasses import dataclass, field
from typing import Optional

from ..identity.node_id import IdentityStore, NodeIdentity, TrafficKey
from ..kademlia.dht import DHTNode, NodeRecord, RoutingTable
from ..routing.onion import CircuitManager, OnionEncryptor
from ..obfuscation.protocol import Obfuscator


TUN_MTU = 1420
DEFAULT_HOPS = 3


@dataclass
class MeshPeer:
    """A discovered peer in the mesh network."""
    node_id: str
    ip: str
    port: int
    is_exit: bool = False
    is_relay: bool = True
    latency_ms: float = 0.0
    last_seen: float = field(default_factory=time.time)


@dataclass
class MeshConfig:
    """Configuration for a mesh node."""
    listen_port: int = 8472
    relay_enabled: bool = True
    exit_enabled: bool = False
    max_hops: int = DEFAULT_HOPS
    obfuscation_mode: str = "auto"
    bootstrap_nodes: list[str] = field(default_factory=list)


class MeshClient:
    """StealthRoute mesh client — TUN interface + overlay routing."""

    def __init__(self, config: Optional[MeshConfig] = None):
        self.config = config or MeshConfig()
        self.identity_store = IdentityStore()
        self.identity = self.identity_store.get_or_create()
        self.dht = DHTNode(
            node_id=self.identity.node_id,
            bind_port=self.config.listen_port,
        )
        self.circuits = CircuitManager()
        self.onion = OnionEncryptor()
        self.obfuscator = Obfuscator(mode=self.config.obfuscation_mode)
        self._peers: dict[str, MeshPeer] = {}
        self._running = False
        self._tun_fd: Optional[int] = None

    def bootstrap(self, seeds: list[dict]) -> int:
        """Add bootstrap nodes and discover peers. Returns count of reachable seeds."""
        records = []
        for seed in seeds:
            rec = NodeRecord(
                node_id=seed["node_id"],
                ip=seed["ip"],
                port=seed["port"],
            )
            records.append(rec)
            self.dht.routing_table.add_node(rec)
        return self.dht.bootstrap(records)

    def discover_peers(self, count: int = 20) -> list[MeshPeer]:
        """Discover peers from DHT. Returns list of discovered peers."""
        all_nodes = self.dht.get_local_peers(count=count)
        discovered = []
        for n in all_nodes:
            peer = MeshPeer(
                node_id=n.node_id,
                ip=n.ip,
                port=n.port,
            )
            self._peers[n.node_id] = peer
            discovered.append(peer)
        return discovered

    def build_circuit(self, path: list[str]) -> str:
        """Build an onion circuit through the given node path."""
        circuit_id = os.urandom(16).hex()
        self.circuits.create_circuit(circuit_id, path)
        return circuit_id

    def select_exit_node(self) -> Optional[MeshPeer]:
        """Select a suitable exit node from discovered peers."""
        exits = [p for p in self._peers.values() if p.is_exit]
        if not exits:
            exits = list(self._peers.values())
        if not exits:
            return None
        exits.sort(key=lambda p: p.latency_ms)
        return exits[0]

    def route_packet(self, packet: bytes, circuit_id: str) -> Optional[bytes]:
        """Route a packet through an onion circuit."""
        circuit = self.circuits.get_circuit(circuit_id)
        if not circuit:
            return None
        # In a real implementation, we'd encrypt and forward through the circuit
        # For the simulation, we return the original packet
        return packet

    def wrap_for_network(self, payload: bytes, dport: int = 443) -> bytes:
        """Wrap payload in DPI-resistant disguise before sending."""
        pkt = self.obfuscator.wrap(payload, dport=dport)
        return pkt.payload

    def unwrap_from_network(self, data: bytes) -> bytes:
        """Unwrap DPI-resistant disguise on received data."""
        from ..obfuscation.protocol import ObfuscatedPacket
        pkt = ObfuscatedPacket(
            outer_sport=51902,
            outer_dport=443,
            payload=data,
            disguise_type="webrtc",
            timestamp=time.time(),
        )
        return self.obfuscator.unwrap(pkt)

    def get_status(self) -> dict:
        """Return current node status."""
        return {
            "node_id": self.identity.node_id,
            "is_running": self._running,
            "peers_known": len(self._peers),
            "circuits_active": len(self.circuits.get_active_circuits()),
            "dht_bucket_count": self.dht.routing_table.bucket_count(),
            "relay_enabled": self.config.relay_enabled,
            "exit_enabled": self.config.exit_enabled,
        }

    def export_identity_seed(self) -> str:
        """Export identity seed for backup."""
        return self.identity_store.get_or_create().export_seed_b64()

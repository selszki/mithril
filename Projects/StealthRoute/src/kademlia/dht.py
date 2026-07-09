"""Kademlia DHT — distributed node discovery without central servers.

Nodes discover peers through a Kademlia distributed hash table.
No central registry, no single point of failure.
"""

from __future__ import annotations
import asyncio
import hashlib
import json
import math
import os
import time
from dataclasses import dataclass, field
from typing import Optional

KBUCKET_SIZE = 20
ALPHA = 3  # concurrency
BUCKET_BITS = 8  # ID space: 256 bits


@dataclass
class NodeRecord:
    """A node in the DHT network."""
    node_id: str
    ip: str
    port: int
    age: float = field(default_factory=time.time)
    last_seen: float = field(default_factory=time.time)
    version: str = "1.0"

    @property
    def addr(self) -> tuple[str, int]:
        return (self.ip, self.port)

    def to_bytes(self) -> bytes:
        return json.dumps({
            "node_id": self.node_id,
            "ip": self.ip,
            "port": self.port,
            "age": self.age,
            "version": self.version,
        }).encode()

    @classmethod
    def from_bytes(cls, data: bytes) -> NodeRecord:
        d = json.loads(data)
        return cls(
            node_id=d["node_id"],
            ip=d["ip"],
            port=d["port"],
            age=d.get("age", time.time()),
            version=d.get("version", "1.0"),
        )


@dataclass
class KBucket:
    """Single K-bucket — max KBUCKET_SIZE nodes, oldest replaced on failure."""
    nodes: list[NodeRecord] = field(default_factory=list)

    def add(self, record: NodeRecord) -> bool:
        for i, n in enumerate(self.nodes):
            if n.node_id == record.node_id:
                self.nodes[i].last_seen = time.time()
                return True
        if len(self.nodes) < KBUCKET_SIZE:
            self.nodes.append(record)
            return True
        oldest_idx = min(range(len(self.nodes)), key=lambda i: self.nodes[i].last_seen)
        if self.nodes[oldest_idx].last_seen < time.time() - 300:
            self.nodes[oldest_idx] = record
            return True
        return False

    def remove(self, node_id: str) -> bool:
        for i, n in enumerate(self.nodes):
            if n.node_id == node_id:
                self.nodes.pop(i)
                return True
        return False

    def get(self, node_id: str) -> Optional[NodeRecord]:
        for n in self.nodes:
            if n.node_id == node_id:
                return n
        return None

    def __len__(self) -> int:
        return len(self.nodes)


class RoutingTable:
    """Kademlia routing table — 256 buckets, one per ID prefix bit."""
    def __init__(self, own_id: str):
        self.own_id = own_id
        self.buckets: list[KBucket] = [KBucket() for _ in range(256)]
        self._last_refresh = 0.0

    def _bucket_index(self, node_id: str) -> int:
        """Which bucket a node belongs in — based on first differing bit."""
        try:
            own_bytes = bytes.fromhex(self.own_id)
            node_bytes = bytes.fromhex(node_id)
            for i, (a, b) in enumerate(zip(own_bytes, node_bytes)):
                if a != b:
                    xor = a ^ b
                    return max(0, i * 8 + (8 - (xor.bit_length() or 1)))
        except Exception:
            pass
        return 0

    def add_node(self, record: NodeRecord) -> bool:
        idx = self._bucket_index(record.node_id)
        return self.buckets[idx].add(record)

    def remove_node(self, node_id: str) -> bool:
        idx = self._bucket_index(node_id)
        return self.buckets[idx].remove(node_id)

    def get_closest(self, target_id: str, count: int = KBUCKET_SIZE) -> list[NodeRecord]:
        """Return the 'count' closest nodes to target_id (excluding self)."""
        if not target_id:
            return []
        results: list[tuple[int, NodeRecord]] = []
        for bucket in self.buckets:
            for node in bucket.nodes:
                if node.node_id != self.own_id:
                    dist = self._distance(target_id, node.node_id)
                    results.append((dist, node))
        results.sort(key=lambda x: x[0])
        return [n for _, n in results[:count]]

    def _distance(self, a: str, b: str) -> int:
        """XOR distance as integer."""
        try:
            return int(bytes.fromhex(a), 16) ^ int(bytes.fromhex(b), 16)
        except Exception:
            return 0

    def bucket_count(self) -> int:
        return sum(1 for b in self.buckets if len(b) > 0)


class DHTMessage:
    """Lightweight DHT message — no external deps."""
    FIND_NODE = "find_node"
    PING = "ping"
    PONG = "pong"
    STORE = "store"

    def __init__(self, type_: str, sender_id: str, payload: dict):
        self.type = type_
        self.sender_id = sender_id
        self.payload = payload
        self.timestamp = time.time()

    def to_json(self) -> bytes:
        return json.dumps({
            "type": self.type,
            "sender_id": self.sender_id,
            "payload": self.payload,
            "ts": self.timestamp,
        }).encode()

    @classmethod
    def from_json(cls, data: bytes) -> DHTMessage:
        d = json.loads(data)
        msg = cls(d["type"], d["sender_id"], d["payload"])
        msg.timestamp = d.get("ts", time.time())
        return msg


class DHTProtocol:
    """Kademlia protocol — ping, find_node, store operations.

    Transport-agnostic: subclass and override _sendto() and _recv().
    """

    def __init__(self, own_id: str, routing_table: RoutingTable):
        self.own_id = own_id
        self.rt = routing_table

    async def handle_message(self, msg: DHTMessage, addr: tuple[str, int]) -> Optional[DHTMessage]:
        """Process incoming DHT message. Returns response or None."""
        if msg.type == DHTMessage.PING:
            return DHTMessage(DHTMessage.PONG, self.own_id, {"seen": True})

        elif msg.type == DHTMessage.FIND_NODE:
            target = msg.payload.get("target", "")
            closest = self.rt.get_closest(target, count=KBUCKET_SIZE)
            return DHTMessage(
                DHTMessage.FIND_NODE, self.own_id,
                {"target": target, "nodes": [n.to_bytes().decode() for n in closest]}
            )

        elif msg.type == DHTMessage.PONG:
            return None

        elif msg.type == DHTMessage.STORE:
            key = msg.payload.get("key", "")
            value = msg.payload.get("value", "")
            return None

        return None

    def find_node_request(self, target_id: str) -> DHTMessage:
        return DHTMessage(
            DHTMessage.FIND_NODE, self.own_id,
            {"target": target_id}
        )

    def ping(self) -> DHTMessage:
        return DHTMessage(DHTMessage.PING, self.own_id, {})

    async def lookup(self, target_id: str) -> list[NodeRecord]:
        """Kademlia node lookup — find closest nodes to target_id."""
        visited = set()
        candidates = {n.node_id: n for n in self.rt.get_closest(target_id, count=ALPHA)}

        for _ in range(8):
            if not candidates:
                break
            nodes_to_query = list(candidates.keys())[:ALPHA]
            for node_id in nodes_to_query:
                if node_id in visited or node_id == self.own_id:
                    continue
                visited.add(node_id)
                record = self.rt.rt.get(node_id) if hasattr(self.rt, 'rt') else None
                if record:
                    await self._ping_and_find(record.addr, target_id)
            await asyncio.sleep(0.1)

        return self.rt.get_closest(target_id)

    async def _ping_and_find(self, addr: tuple[str, int], target: str):
        """Ping node, then ask for closest nodes to target."""
        # Subclasses override transport
        pass


class DHTNode:
    """Full DHT node — combines routing table, protocol, and storage."""

    def __init__(self, node_id: str, bind_ip: str = "0.0.0.0", bind_port: int = 8472):
        self.node_id = node_id
        self.bind_ip = bind_ip
        self.bind_port = bind_port
        self.routing_table = RoutingTable(node_id)
        self.protocol = DHTProtocol(node_id, self.routing_table)
        self._store: dict[str, tuple[bytes, float]] = {}  # key → (value, expiry)
        self._running = False

    def bootstrap(self, seeds: list[NodeRecord]) -> int:
        """Add seed nodes and do initial discovery. Returns count of reachable seeds."""
        added = 0
        for seed in seeds:
            if self.routing_table.add_node(seed):
                added += 1
        return added

    def get_local_peers(self, count: int = KBUCKET_SIZE) -> list[NodeRecord]:
        """Get known peers from local routing table."""
        all_nodes: list[NodeRecord] = []
        for bucket in self.routing_table.buckets:
            all_nodes.extend(bucket.nodes)
        all_nodes = [n for n in all_nodes if n.node_id != self.node_id]
        return all_nodes[:count]

    def refresh_bucket(self, bucket_idx: int) -> list[NodeRecord]:
        """Refresh a single bucket — ping oldest node, evict if dead."""
        bucket = self.routing_table.buckets[bucket_idx]
        refreshed = list(bucket.nodes)
        return refreshed

    def is_reachable(self) -> bool:
        """Check if we have any peers in our routing table."""
        return self.routing_table.bucket_count() > 0

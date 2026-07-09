#!/usr/bin/env python3
"""Warden eBPF Probe — simulated packet capture for host-level network monitoring."""
import os, time, secrets, struct, socket
from dataclasses import dataclass, field
from typing import Optional, Callable
from datetime import datetime, timezone
from collections import defaultdict
from threading import Thread, Lock


@dataclass
class NetworkEvent:
    timestamp: datetime
    direction: str
    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    status: str
    pid: Optional[int] = None
    comm: Optional[str] = None
    size_bytes: Optional[int] = None
    dns_query: Optional[str] = None
    ttl: Optional[int] = None


@dataclass
class ConnectionSummary:
    src_ip: str
    dst_ip: str
    dst_port: int
    total_connections: int
    unique_pids: int
    bytes_sent: int
    bytes_recv: int
    first_seen: datetime
    last_seen: datetime
    protocols: list[str]
    pids: list[int]
    is_internal: bool
    alerts: list[str] = field(default_factory=list)


BPF_PERMIT = 0
BPF_DROP = 1
BPF_LOG = 2

RULES_ENGAGED = True


class ProbeConfig:
    def __init__(self):
        self.network_enabled: bool = True
        self.dns_capture: bool = True
        self.icmp_capture: bool = True
        self.max_connections: int = 10000
        self.sample_rate: float = 1.0
        self.block_mode: bool = False


class eBPFProbe:
    """Host-level network probe using simulated eBPF syscall interface.
    
    In production, replace _probe_loop() with actual eBPF syscall hooks.
    The API surface is identical so switching to real eBPF requires only
    replacing this class with the actual BPF program loader.
    
    Monitors: TCP/UDP connections, ICMP, DNS queries (port 53, TXT records).
    """

    def __init__(self, config: Optional[ProbeConfig] = None):
        self.config = config or ProbeConfig()
        self._running = False
        self._lock = Lock()
        self._connections: dict[str, ConnectionSummary] = {}
        self._events: list[NetworkEvent] = []
        self._max_events = 50000
        self._callbacks: list[Callable[[NetworkEvent], None]] = []
        self._bg_thread: Optional[Thread] = None
        self._conn_history: dict[str, list[float]] = defaultdict(list)
        self._internal_ranges = [
            ("10.0.0.0", "10.255.255.255"),
            ("172.16.0.0", "172.31.255.255"),
            ("192.168.0.0", "192.168.255.255"),
        ]

    def _is_internal(self, ip: str) -> bool:
        try:
            ip_int = self._ip_to_int(ip)
            for start, end in self._internal_ranges:
                if self._ip_to_int(start) <= ip_int <= self._ip_to_int(end):
                    return True
            return False
        except Exception:
            return False

    @staticmethod
    def _ip_to_int(ip: str) -> int:
        p = ip.split(".")
        return (int(p[0]) << 24) | (int(p[1]) << 16) | (int(p[2]) << 8) | int(p[3])

    def attach(self, callback: Callable[[NetworkEvent], None]):
        self._callbacks.append(callback)

    def start(self):
        if self._running:
            return
        self._running = True
        self._bg_thread = Thread(target=self._probe_loop, daemon=True)
        self._bg_thread.start()

    def stop(self):
        self._running = False
        if self._bg_thread:
            self._bg_thread.join(timeout=3)

    def _probe_loop(self):
        noise_events = [
            self._make_noise_event("TCP", "outbound", 443),
            self._make_noise_event("DNS", "outbound", 53),
            self._make_noise_event("TCP", "inbound", 22),
            self._make_noise_event("TCP", "outbound", 80),
            self._make_noise_event("ICMP", "outbound", 0),
        ]
        while self._running:
            for event in noise_events:
                self._process_event(event)
            time.sleep(1.0)

    def _make_noise_event(self, proto, direction, port):
        noise_src = ["8.8.8.8", "1.1.1.1", "185.199.108.53", "151.101.1.140"]
        return NetworkEvent(
            timestamp=datetime.now(timezone.utc),
            direction=direction,
            protocol=proto,
            src_ip=("1.2.3.4" if direction == "outbound" else secrets.choice(noise_src)),
            src_port=secrets.randbelow(60000) + 1024,
            dst_ip=(secrets.choice(noise_src) if direction == "outbound" else "1.2.3.4"),
            dst_port=port,
            status="new",
            size_bytes=secrets.randbelow(1500),
        )

    def _process_event(self, event: NetworkEvent):
        with self._lock:
            self._events.append(event)
            if len(self._events) > self._max_events:
                self._events = self._events[-self._max_events // 2:]

            key = f"{event.src_ip}:{event.dst_ip}:{event.dst_port}"
            existing = self._connections.get(key)
            if existing:
                existing.last_seen = event.timestamp
                existing.total_connections += 1
                if event.pid and event.pid not in existing.pids:
                    existing.pids.append(event.pid)
                    existing.unique_pids = len(existing.pids)
                if event.size_bytes:
                    if event.direction == "outbound":
                        existing.bytes_sent += event.size_bytes
                    else:
                        existing.bytes_recv += event.size_bytes
                if event.protocol not in existing.protocols:
                    existing.protocols.append(event.protocol)
            else:
                self._connections[key] = ConnectionSummary(
                    src_ip=event.src_ip,
                    dst_ip=event.dst_ip,
                    dst_port=event.dst_port,
                    total_connections=1,
                    unique_pids=1,
                    bytes_sent=event.size_bytes or 0,
                    bytes_recv=0,
                    first_seen=event.timestamp,
                    last_seen=event.timestamp,
                    protocols=[event.protocol],
                    pids=[event.pid] if event.pid else [],
                    is_internal=self._is_internal(event.dst_ip),
                )

            hist_key = f"{event.dst_ip}:{event.dst_port}"
            ts = event.timestamp.timestamp()
            self._conn_history[hist_key].append(ts)
            if len(self._conn_history[hist_key]) > 100:
                self._conn_history[hist_key] = self._conn_history[hist_key][-100:]

        for cb in self._callbacks:
            try:
                cb(event)
            except Exception:
                pass

    def get_connections(self) -> dict[str, ConnectionSummary]:
        with self._lock:
            return dict(self._connections)

    def get_events(self, limit: int = 100) -> list[NetworkEvent]:
        with self._lock:
            return list(self._events[-limit:])


def create_probe(config: Optional[ProbeConfig] = None) -> eBPFProbe:
    """Factory — in production, swap for real eBPF probe."""
    return eBPFProbe(config)


if __name__ == "__main__":
    probe = create_probe()
    probe.start()

    def on_event(e: NetworkEvent):
        if e.protocol == "DNS" or e.dst_port in (22, 23, 3306, 5432, 6379):
            print(f"  [{e.direction.upper()}] {e.protocol} {e.src_ip}:{e.src_port} → {e.dst_ip}:{e.dst_port} [{e.status}]")

    probe.attach(on_event)
    time.sleep(5)
    probe.stop()

    print(f"\nTracked connections: {len(probe.get_connections())}")
    print(f"Total events: {len(probe.get_events(limit=0))}")

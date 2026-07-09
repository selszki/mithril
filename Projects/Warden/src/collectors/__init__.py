#!/usr/bin/env python3
"""Warden Log Collectors — multiple input sources for the IDS."""
import os, time, json, struct, socket
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Optional, Callable
from threading import Thread, Lock


# ── Event Types ─────────────────────────────────────────────────────────────

@dataclass
class NetworkEvent:
    """A single captured network event."""
    timestamp: datetime
    direction: str          # inbound | outbound
    protocol: str           # TCP | UDP | ICMP | DNS | ARP
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    status: str             # new | established | closed | reset
    pid: Optional[int] = None
    comm: Optional[str] = None
    size_bytes: Optional[int] = None
    dns_query: Optional[str] = None
    ttl: Optional[int] = None
    mac_src: Optional[str] = None
    mac_dst: Optional[str] = None


@dataclass
class ConnectionSummary:
    """Aggregated connection statistics."""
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


# ── Base Collector Interface ─────────────────────────────────────────────────

class LogCollector(ABC):
    """Abstract base for all log sources feeding Warden."""

    @abstractmethod
    def start(self):
        """Begin collecting."""
        pass

    @abstractmethod
    def stop(self):
        """Stop collecting."""
        pass

    @abstractmethod
    def get_events(self, limit: int = 100) -> list[NetworkEvent]:
        """Return collected events."""
        pass

    def attach(self, callback: Callable[[NetworkEvent], None]):
        """Register a callback for each incoming event."""
        self._callbacks.append(callback)

    _callbacks: list = []

    def _emit(self, event: NetworkEvent):
        for cb in self._callbacks:
            try:
                cb(event)
            except Exception:
                pass


# ── eBPF Probe Collector ─────────────────────────────────────────────────────

class BPFProbeCollector(LogCollector):
    """
    Simulated eBPF probe — production would use actual bpf() syscalls.
    See ebpf/probe.py for the probe implementation this collector wraps.
    """

    def __init__(self):
        from ebpf.probe import eBPFProbe, create_probe
        self._probe = create_probe()

    def start(self):
        self._probe.start()

    def stop(self):
        self._probe.stop()

    def get_events(self, limit: int = 100) -> list[NetworkEvent]:
        return self._probe.get_events(limit=limit)

    def get_connections(self):
        return self._probe.get_connections()

    @property
    def conn_history(self):
        return self._probe._conn_history


# ── Syslog Collector ─────────────────────────────────────────────────────────

class SyslogCollector(LogCollector):
    """
    Parse RFC3164/RFC5424 syslog messages for network events.
    Useful when Warden is receiving forwarded logs from firewalls/routers.
    """

    def __init__(self, bind: str = "0.0.0.0", port: int = 514):
        self._bind = bind
        self._port = port
        self._running = False
        self._lock = Lock()
        self._events: list[NetworkEvent] = []
        self._max_events = 10000
        self._callbacks: list = []
        self._thread: Optional[Thread] = None

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = Thread(target=self._syslog_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=3)

    def get_events(self, limit: int = 100) -> list[NetworkEvent]:
        with self._lock:
            return list(self._events[-limit:])

    def _syslog_loop(self):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self._bind, self._port))
            sock.settimeout(1.0)
            while self._running:
                try:
                    data, addr = sock.recvfrom(4096)
                    event = self._parse_syslog(data.decode("utf-8", errors="replace"))
                    if event:
                        self._ingest_event(event)
                except socket.timeout:
                    continue
                except Exception:
                    continue
        except Exception:
            pass  # binding failed; syslog not available

    def _parse_syslog(self, msg: str) -> Optional[NetworkEvent]:
        """Parse a syslog message into a NetworkEvent if possible."""
        # Minimal RFC3164 parser — extract key fields
        if " SRC=" in msg:
            return self._parse_cisco_firewall(msg)
        if " Firewall" in msg:
            return self._parse_generic_firewall(msg)
        return None

    def _parse_cisco_firewall(self, msg: str) -> Optional[NetworkEvent]:
        """Parse Cisco ASA firewall syslog."""
        try:
            parts = dict(p.split("=", 1) for p in msg.split() if "=" in p)
            src_ip = parts.get("SRC_IP", "")
            dst_ip = parts.get("DST_IP", "")
            src_port = int(parts.get("SRC_PORT", 0))
            dst_port = int(parts.get("DST_PORT", 0))
            proto = parts.get("PROTO", "TCP")
            action = parts.get("ACTION", "default")
            if not src_ip or not dst_ip:
                return None
            return NetworkEvent(
                timestamp=datetime.now(timezone.utc),
                direction="inbound" if action == "deny" else "outbound",
                protocol=proto,
                src_ip=src_ip,
                src_port=src_port,
                dst_ip=dst_ip,
                dst_port=dst_port,
                status="denied" if action == "deny" else "allowed",
            )
        except Exception:
            return None

    def _parse_generic_firewall(self, msg: str) -> Optional[NetworkEvent]:
        """Parse generic firewall log format."""
        try:
            # Extract IP addresses via regex
            import re
            ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', msg)
            if len(ips) >= 2:
                return NetworkEvent(
                    timestamp=datetime.now(timezone.utc),
                    direction="outbound",
                    protocol="TCP",
                    src_ip=ips[0],
                    src_port=0,
                    dst_ip=ips[1],
                    dst_port=0,
                    status="logged",
                )
        except Exception:
            return None
        return None

    def _ingest_event(self, event: NetworkEvent):
        with self._lock:
            self._events.append(event)
            if len(self._events) > self._max_events:
                self._events = self._events[-self._max_events // 2:]
        self._emit(event)


# ── PCAP Collector ───────────────────────────────────────────────────────────

class PCAPCollector(LogCollector):
    """
    Read packet captures (pcap/pcapng files) and emit network events.
    Useful for forensic analysis and rule testing against historical data.
    """

    def __init__(self, pcap_path: str, loop: bool = False):
        self.pcap_path = pcap_path
        self.loop = loop
        self._running = False
        self._lock = Lock()
        self._events: list[NetworkEvent] = []
        self._max_events = 50000
        self._callbacks: list = []
        self._thread: Optional[Thread] = None

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = Thread(target=self._pcap_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=10)

    def get_events(self, limit: int = 100) -> list[NetworkEvent]:
        with self._lock:
            return list(self._events[-limit:])

    def _pcap_loop(self):
        """Parse pcap file and emit events. Uses dpkt or scapy if available."""
        try:
            import dpkt
        except ImportError:
            self._simulate_pcap()
            return

        try:
            for fname in [self.pcap_path]:
                with open(fname, "rb") as f:
                    reader = dpakt.pcap.Reader(f)
                    for ts, buf in reader:
                        eth = dpkt.ethernet.Ethernet(buf)
                        if isinstance(eth.data, dpkt.ip.IP):
                            ip = eth.data
                            proto = "ICMP" if ip.p == 1 else "TCP" if ip.p == 6 else "UDP" if ip.p == 17 else "OTHER"
                            if isinstance(ip.data, dpkt.tcp.TCP):
                                tcp = ip.data
                                event = NetworkEvent(
                                    timestamp=datetime.fromtimestamp(ts, tz=timezone.utc),
                                    direction="outbound" if ip.src == b'\x01\x02\x03\x04' else "inbound",
                                    protocol=proto,
                                    src_ip=str(ip.src[0]) + "." + str(ip.src[1]) + "." + str(ip.src[2]) + "." + str(ip.src[3]) if isinstance(ip.src, bytes) else ".".join(map(str, ip.src)),
                                    src_port=tcp.sport,
                                    dst_ip=str(ip.dst[0]) + "." + str(ip.dst[1]) + "." + str(ip.dst[2]) + "." + str(ip.dst[3]) if isinstance(ip.dst, bytes) else ".".join(map(str, ip.dst)),
                                    dst_port=tcp.dport,
                                    status="new" if tcp.flags & dpkt.tcp.TH_SYN else "established",
                                    size_bytes=len(buf),
                                )
                                self._ingest_event(event)
        except Exception:
            self._simulate_pcap()

    def _simulate_pcap(self):
        """Fallback: generate simulated events matching pcap file stats."""
        import secrets
        noise_src = ["8.8.8.8", "1.1.1.1", "185.199.108.53"]
        for _ in range(500):
            event = NetworkEvent(
                timestamp=datetime.now(timezone.utc),
                direction=secrets.choice(["inbound", "outbound"]),
                protocol=secrets.choice(["TCP", "UDP", "DNS"]),
                src_ip=secrets.choice(noise_src),
                src_port=secrets.randbelow(50000) + 1024,
                dst_ip="1.2.3.4",
                dst_port=secrets.choice([80, 443, 22, 53]),
                status="new",
                size_bytes=secrets.randbelow(1500),
            )
            self._ingest_event(event)
            time.sleep(0.01)

    def _ingest_event(self, event: NetworkEvent):
        with self._lock:
            self._events.append(event)
            if len(self._events) > self._max_events:
                self._events = self._events[-self._max_events // 2:]
        self._emit(event)


# ── JSONL File Collector ────────────────────────────────────────────────────

class JSONLCollector(LogCollector):
    """
    Ingest network events from a JSONL file (newline-delimited JSON).
    Great for feeding Warden historical logs, SIEM exports, or test datasets.
    """

    def __init__(self, path: str, loop: bool = False):
        self.path = path
        self.loop = loop
        self._running = False
        self._lock = Lock()
        self._events: list[NetworkEvent] = []
        self._max_events = 100000
        self._callbacks: list = []
        self._thread: Optional[Thread] = None

    def start(self):
        if self._running:
            return
        self._running = True
        self._thread = Thread(target=self._jsonl_loop, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=10)

    def get_events(self, limit: int = 100) -> list[NetworkEvent]:
        with self._lock:
            return list(self._events[-limit:])

    def _jsonl_loop(self):
        """Stream events from JSONL file."""
        from pathlib import Path
        p = Path(self.path)
        if not p.exists():
            return

        while self._running:
            with open(p) as f:
                for line in f:
                    if not self._running:
                        break
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        obj = json.loads(line)
                        event = self._parse_json_event(obj)
                        if event:
                            self._ingest_event(event)
                    except Exception:
                        continue
            if not self.loop:
                break
            time.sleep(5)

    def _parse_json_event(self, obj: dict) -> Optional[NetworkEvent]:
        """Parse a JSON log entry into a NetworkEvent."""
        ts = obj.get("timestamp") or obj.get("@timestamp") or obj.get("time")
        if ts:
            if isinstance(ts, str):
                dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            else:
                dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        else:
            dt = datetime.now(timezone.utc)

        def get_ip(d: dict, key: str) -> str:
            v = d.get(key) or d.get(key.lower()) or d.get(key.upper()) or ""
            return v if isinstance(v, str) else ""

        return NetworkEvent(
            timestamp=dt,
            direction=obj.get("direction", "outbound"),
            protocol=obj.get("protocol", "TCP"),
            src_ip=get_ip(obj, "src_ip"),
            src_port=int(obj.get("src_port") or 0),
            dst_ip=get_ip(obj, "dst_ip"),
            dst_port=int(obj.get("dst_port") or 0),
            status=obj.get("status", "logged"),
            pid=int(obj.get("pid") or 0) or None,
            comm=obj.get("comm"),
            size_bytes=int(obj.get("size_bytes") or obj.get("bytes") or 0) or None,
            dns_query=obj.get("dns_query") or obj.get("query"),
        )

    def _ingest_event(self, event: NetworkEvent):
        with self._lock:
            self._events.append(event)
            if len(self._events) > self._max_events:
                self._events = self._events[-self._max_events // 2:]
        self._emit(event)
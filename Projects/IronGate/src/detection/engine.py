#!/usr/bin/env python3
"""
IronGate Detection Engine — Rule-based anomaly detection
Matches network events against community-contributed rules.
Supports: port scan, lateral movement, C2 beaconing, DNS exfil, ARP spoof.
"""
import os
import json
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Optional

from ebpf.probe import NetworkEvent, ConnectionSummary, eBPFProbe


# ── Rule Types ────────────────────────────────────────────────────────────────

@dataclass
class DetectionRule:
    id: str
    name: str
    description: str
    category: str
    severity: str
    status: str = "active"
    protocol: Optional[str] = None
    ports: Optional[list[int]] = None
    threshold: Optional[int] = None
    window_seconds: Optional[int] = 300
    src_ips: Optional[list[str]] = None
    dst_ips: Optional[list[str]] = None
    regex_pattern: Optional[str] = None
    interval_tolerance_ms: Optional[float] = None
    mitre_tactics: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    test_case: Optional[str] = None
    created_by: str = "irongate"
    votes: int = 0


# ── Built-in Rules ────────────────────────────────────────────────────────────

def get_builtin_rules() -> list[DetectionRule]:
    return [
        DetectionRule(id="irg-001", name="TCP Port Scan",
            description="Sequential connection attempts to multiple ports from same source",
            category="port_scan", severity="high",
            threshold=15, window_seconds=60,
            mitre_tactics=["TA0009"], mitre_techniques=["T1046"],
            test_case="atomic -T T1046 -S 1"),
        DetectionRule(id="irg-002", name="Lateral Movement Sweep",
            description="Host scanning internal subnet with connections to multiple internal IPs",
            category="lateral_movement", severity="critical",
            threshold=20, window_seconds=120,
            mitre_tactics=["TA0008"], mitre_techniques=["T1021"],
            test_case="atomic -T T1021 --scan-internal"),
        DetectionRule(id="irg-003", name="C2 Beaconing (Periodic Callback)",
            description="Regular periodic connections to same destination suggesting C2 callback",
            category="beaconing", severity="high",
            interval_tolerance_ms=5000,
            mitre_tactics=["TA0011"], mitre_techniques=["T1071"],
            test_case="atomic -T T1071 --beacon"),
        DetectionRule(id="irg-004", name="DNS Exfiltration (Large TXT)",
            description="Large DNS TXT queries often indicate data exfiltration",
            category="dns_exfil", severity="high",
            regex_pattern=r".{200,}",
            mitre_tactics=["TA0010"], mitre_techniques=["T1048"],
            test_case="atomic -T T1048 --dns-txt-exfil"),
        DetectionRule(id="irg-005", name="RDP Brute Force",
            description="Multiple failed RDP connections from same source",
            category="port_scan", severity="critical",
            ports=[3389], threshold=30, window_seconds=300,
            mitre_tactics=["TA0006"], mitre_techniques=["T1110"],
            test_case="atomic -T T1110 --rdp"),
        DetectionRule(id="irg-006", name="Database Port Exposure",
            description="Direct connection attempts to database ports from non-whitelisted IPs",
            category="port_scan", severity="high",
            ports=[3306, 5432, 27017, 6379, 11211, 9200],
            mitre_tactics=["TA0007"], mitre_techniques=["T1018"]),
        DetectionRule(id="irg-007", name="SSH Brute Force",
            description="Multiple failed SSH connections suggesting brute force attack",
            category="port_scan", severity="high",
            ports=[22], threshold=10, window_seconds=120,
            mitre_tactics=["TA0006"], mitre_techniques=["T1110"],
            test_case="atomic -T T1110 --ssh"),
        DetectionRule(id="irg-008", name="HTTP Beacon (Suspicious User-Agent)",
            description="Periodic HTTP requests with suspicious user-agent patterns",
            category="beaconing", severity="medium",
            threshold=5, window_seconds=60,
            mitre_tactics=["TA0011"], mitre_techniques=["T1071"]),
    ]


@dataclass
class DetectionAlert:
    rule_id: str
    rule_name: str
    severity: str
    category: str
    message: str
    src_ip: str
    dst_ip: str
    dst_port: Optional[int]
    timestamp: datetime
    mitre_tactics: list[str]
    mitre_techniques: list[str]
    event_count: int
    evidence: list[str] = field(default_factory=list)


class DetectionEngine:
    def __init__(self, probe: Optional[eBPFProbe] = None):
        self.probe = probe
        self.rules: dict[str, DetectionRule] = {r.id: r for r in get_builtin_rules()}
        self.alerts: list[DetectionAlert] = []
        self._conn_counts: dict[str, list[tuple[datetime, str]]] = {}
        self._alert_fingerprint: dict[str, datetime] = {}

    def load_rule(self, rule: DetectionRule):
        self.rules[rule.id] = rule

    def remove_rule(self, rule_id: str):
        self.rules.pop(rule_id, None)

    def on_network_event(self, event: NetworkEvent):
        self._check_port_scan(event)
        self._check_database_exposure(event)

    def _check_port_scan(self, event: NetworkEvent):
        key = event.src_ip
        now = event.timestamp
        if key not in self._conn_counts:
            self._conn_counts[key] = []
        self._conn_counts[key].append((now, f"{event.dst_ip}:{event.dst_port}"))
        cutoff = now - timedelta(seconds=60)
        self._conn_counts[key] = [(t, d) for (t, d) in self._conn_counts[key] if t > cutoff]
        if len(self._conn_counts[key]) >= 15:
            unique_dsts = len(set(d for _, d in self._conn_counts[key]))
            if unique_dsts >= 10:
                self._emit_alert(
                    rule_id="irg-001", src_ip=event.src_ip, dst_ip="multiple", dst_port=None,
                    message=f"Port scan detected from {event.src_ip}: {unique_dsts} ports in <60s",
                    event_count=len(self._conn_counts[key]))
                self._conn_counts[key] = []

    def _check_database_exposure(self, event: NetworkEvent):
        db_ports = {3306, 5432, 27017, 6379, 11211, 9200, 1521, 1433}
        if event.dst_port in db_ports:
            if not self._is_rfc1918(event.src_ip) and event.direction == "inbound":
                self._emit_alert(
                    rule_id="irg-006", src_ip=event.src_ip, dst_ip=event.dst_ip, dst_port=event.dst_port,
                    message=f"External connection to database port {event.dst_port} from {event.src_ip}",
                    event_count=1)

    def run_batch_detection(self):
        if not self.probe:
            return []
        connections = self.probe.get_connections()
        self._detect_lateral_movement(connections)
        self._detect_beaconing(connections)
        return self.alerts[-50:]

    def _detect_lateral_movement(self, connections: dict[str, ConnectionSummary]):
        internal_scanners: dict[str, set[str]] = defaultdict(set)
        for conn in connections.values():
            if conn.is_internal and conn.total_connections >= 3:
                internal_scanners[conn.src_ip].add(conn.dst_ip)
        for src_ip, internal_targets in internal_scanners.items():
            if len(internal_targets) >= 5:
                self._emit_alert(
                    rule_id="irg-002", src_ip=src_ip, dst_ip="multiple-internal", dst_port=None,
                    message=f"Lateral movement sweep from {src_ip}: {len(internal_targets)} internal hosts probed",
                    event_count=len(internal_targets))

    def _detect_beaconing(self, connections: dict[str, ConnectionSummary]):
        if not self.probe:
            return
        for conn in connections.values():
            key = f"{conn.dst_ip}:{conn.dst_port}"
            hist = self.probe._conn_history.get(key, [])
            if len(hist) < 5:
                continue
            intervals = [hist[i+1] - hist[i] for i in range(len(hist)-1)]
            if not intervals:
                continue
            avg_interval = sum(intervals) / len(intervals)
            variance = sum((i - avg_interval)**2 for i in intervals) / len(intervals)
            std_dev = variance ** 0.5
            if std_dev < 1.5 and avg_interval > 10:
                self._emit_alert(
                    rule_id="irg-003", src_ip=conn.src_ip, dst_ip=conn.dst_ip, dst_port=conn.dst_port,
                    message=f"C2 beaconing: regular callback to {conn.dst_ip}:{conn.dst_port} (avg {avg_interval:.1f}s, std {std_dev:.2f})",
                    event_count=len(hist))

    def _emit_alert(self, rule_id: str, src_ip: str, dst_ip: str, dst_port: Optional[int],
                    message: str, event_count: int):
        rule = self.rules.get(rule_id)
        if not rule:
            return
        fingerprint = f"{rule_id}:{src_ip}:{dst_ip}"
        now = datetime.now(timezone.utc)
        if fingerprint in self._alert_fingerprint:
            if (now - self._alert_fingerprint[fingerprint]).total_seconds() < 300:
                return
        self._alert_fingerprint[fingerprint] = now
        alert = DetectionAlert(
            rule_id=rule_id, rule_name=rule.name, severity=rule.severity, category=rule.category,
            message=message, src_ip=src_ip, dst_ip=dst_ip, dst_port=dst_port, timestamp=now,
            mitre_tactics=rule.mitre_tactics, mitre_techniques=rule.mitre_techniques,
            event_count=event_count)
        self.alerts.append(alert)
        if rule.severity == "critical":
            self._telegram_notify(alert)

    def _telegram_notify(self, alert: DetectionAlert):
        bot_token = os.environ.get("IRONTELEGRAM_BOT_TOKEN", "")
        chat_id = os.environ.get("IRONTELEGRAM_CHAT_ID", "")
        if not bot_token or not chat_id:
            return
        try:
            import requests
            text = f"🚨 [IronGate] {alert.severity.upper()}: {alert.rule_name}\n{alert.message}"
            requests.post(f"https://api.telegram.org/bot{bot_token}/sendMessage",
                         json={"chat_id": chat_id, "text": text}, timeout=5)
        except Exception:
            pass

    @staticmethod
    def _is_rfc1918(ip: str) -> bool:
        try:
            p = list(map(int, ip.split(".")))
            if p[0] == 10: return True
            if p[0] == 172 and 16 <= p[1] <= 31: return True
            if p[0] == 192 and p[1] == 168: return True
            return False
        except Exception:
            return False

    def get_alerts(self, severity: Optional[str] = None, limit: int = 50) -> list[dict]:
        alerts = self.alerts[-limit:]
        if severity:
            alerts = [a for a in alerts if a.severity == severity]
        return [{
            "id": f"irg-{len(self.alerts) - i}",
            "rule_id": a.rule_id, "name": a.rule_name, "severity": a.severity, "category": a.category,
            "message": a.message, "src_ip": a.src_ip, "dst_ip": a.dst_ip, "dst_port": a.dst_port,
            "timestamp": a.timestamp.isoformat(), "mitre_tactics": a.mitre_tactics,
            "mitre_techniques": a.mitre_techniques, "event_count": a.event_count,
        } for i, a in enumerate(reversed(alerts))]


if __name__ == "__main__":
    probe = eBPFProbe()
    engine = DetectionEngine(probe)
    probe.attach(engine.on_network_event)
    probe.start()
    print(f"[IronGate] Detection running with {len(engine.rules)} rules")
    time.sleep(10)
    probe.stop()
    alerts = engine.get_alerts()
    print(f"Alerts: {len(alerts)}")
    for a in alerts[:5]:
        print(f"  [{a['severity']}] {a['name']}: {a['message']}")

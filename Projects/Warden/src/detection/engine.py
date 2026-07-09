#!/usr/bin/env python3
"""Warden Detection Engine — Unified host IDS detection logic."""
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone, timedelta
from typing import Optional

from ebpf.probe import NetworkEvent, ConnectionSummary
from rules.warden.rules import DetectionRule, load_rules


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
    """Core detection engine — matches network events against all Warden rules."""

    def __init__(self, rules: Optional[dict[str, DetectionRule]] = None):
        self.rules = rules or load_rules()
        self.alerts: list[DetectionAlert] = []
        self._conn_counts: dict[str, list[tuple[datetime, str]]] = field(default_factory=lambda: defaultdict(list))
        self._arp_table: dict[str, list[tuple[datetime, str]]] = field(default_factory=lambda: defaultdict(list))
        self._alert_fingerprint: dict[str, datetime] = {}
        self._bytes_window: dict[str, list[tuple[datetime, int]]] = field(default_factory=lambda: defaultdict(list))

    def load_rule(self, rule: DetectionRule) -> None:
        self.rules[rule.id] = rule

    def remove_rule(self, rule_id: str) -> None:
        self.rules.pop(rule_id, None)

    def on_network_event(self, event: NetworkEvent) -> None:
        self._check_port_scan(event)
        self._check_ssh_brute_force(event)
        self._check_rdp_brute_force(event)
        self._check_database_exposure(event)
        self._check_ftp_brute_force(event)
        self._check_smb_brute_force(event)
        self._check_http_auth_brute(event)
        self._check_large_outbound(event)

    def on_arp_event(self, ip: str, mac: str) -> None:
        now = datetime.now(timezone.utc)
        if ip not in self._arp_table:
            self._arp_table[ip] = []
        self._arp_table[ip].append((now, mac))
        cutoff = now - timedelta(seconds=60)
        self._arp_table[ip] = [(t, m) for (t, m) in self._arp_table[ip] if t > cutoff]
        unique_macs = set(m for _, m in self._arp_table[ip])
        if len(unique_macs) >= 3:
            self._emit_alert(
                rule_id="wd-005", src_ip=ip, dst_ip="multiple", dst_port=None,
                message=f"ARP spoofing detected for {ip}: {len(unique_macs)} MACs in <60s",
                event_count=len(unique_macs))

    # ── Individual detection methods ───────────────────────────────────────

    def _check_port_scan(self, event: NetworkEvent) -> None:
        rule = self.rules.get("wd-001")
        if not rule:
            return
        key = event.src_ip
        now = event.timestamp
        self._conn_counts.setdefault(key, [])
        self._conn_counts[key].append((now, f"{event.dst_ip}:{event.dst_port}"))
        cutoff = now - timedelta(seconds=rule.window_seconds)
        self._conn_counts[key] = [(t, d) for (t, d) in self._conn_counts[key] if t > cutoff]
        if len(self._conn_counts[key]) >= (rule.threshold or 15):
            unique_dsts = len(set(d for _, d in self._conn_counts[key]))
            if unique_dsts >= 10:
                self._emit_alert(
                    rule_id=rule.id, src_ip=event.src_ip, dst_ip="multiple", dst_port=None,
                    message=f"Port scan from {event.src_ip}: {unique_dsts} ports in <{rule.window_seconds}s",
                    event_count=len(self._conn_counts[key]))
                self._conn_counts[key] = []

    def _check_ssh_brute_force(self, event: NetworkEvent) -> None:
        if event.dst_port != 22:
            return
        rule = self.rules.get("wd-004")
        if not rule:
            return
        key = f"ssh:{event.src_ip}"
        now = event.timestamp
        self._conn_counts.setdefault(key, [])
        self._conn_counts[key].append((now, ""))
        cutoff = now - timedelta(seconds=rule.window_seconds)
        self._conn_counts[key] = [(t, d) for (t, d) in self._conn_counts[key] if t > cutoff]
        if len(self._conn_counts[key]) >= (rule.threshold or 10):
            self._emit_alert(
                rule_id=rule.id, src_ip=event.src_ip, dst_ip=event.dst_ip, dst_port=22,
                message=f"SSH brute force from {event.src_ip}: {len(self._conn_counts[key])} attempts in <{rule.window_seconds}s",
                event_count=len(self._conn_counts[key]))
            self._conn_counts[key] = []

    def _check_rdp_brute_force(self, event: NetworkEvent) -> None:
        if event.dst_port != 3389:
            return
        rule = self.rules.get("irg-007")
        if not rule:
            return
        key = f"rdp:{event.src_ip}"
        now = event.timestamp
        self._conn_counts.setdefault(key, [])
        self._conn_counts[key].append((now, ""))
        cutoff = now - timedelta(seconds=rule.window_seconds)
        self._conn_counts[key] = [(t, d) for (t, d) in self._conn_counts[key] if t > cutoff]
        if len(self._conn_counts[key]) >= (rule.threshold or 30):
            self._emit_alert(
                rule_id=rule.id, src_ip=event.src_ip, dst_ip=event.dst_ip, dst_port=3389,
                message=f"RDP brute force from {event.src_ip}: {len(self._conn_counts[key])} attempts in <{rule.window_seconds}s",
                event_count=len(self._conn_counts[key]))
            self._conn_counts[key] = []

    def _check_database_exposure(self, event: NetworkEvent) -> None:
        db_ports = {3306, 5432, 27017, 6379, 11211, 9200, 1521, 1433}
        rule = self.rules.get("irg-006")
        if not rule or event.dst_port not in db_ports:
            return
        if not self._is_rfc1918(event.src_ip) and event.direction == "inbound":
            self._emit_alert(
                rule_id=rule.id, src_ip=event.src_ip, dst_ip=event.dst_ip, dst_port=event.dst_port,
                message=f"External connection to database port {event.dst_port} from {event.src_ip}",
                event_count=1)

    def _check_ftp_brute_force(self, event: NetworkEvent) -> None:
        if event.dst_port != 21:
            return
        rule = self.rules.get("wd-030")
        if not rule:
            return
        key = f"ftp:{event.src_ip}"
        now = event.timestamp
        self._conn_counts.setdefault(key, [])
        self._conn_counts[key].append((now, ""))
        cutoff = now - timedelta(seconds=rule.window_seconds)
        self._conn_counts[key] = [(t, d) for (t, d) in self._conn_counts[key] if t > cutoff]
        if len(self._conn_counts[key]) >= (rule.threshold or 10):
            self._emit_alert(
                rule_id=rule.id, src_ip=event.src_ip, dst_ip=event.dst_ip, dst_port=21,
                message=f"FTP brute force from {event.src_ip}: {len(self._conn_counts[key])} attempts in <{rule.window_seconds}s",
                event_count=len(self._conn_counts[key]))
            self._conn_counts[key] = []

    def _check_smb_brute_force(self, event: NetworkEvent) -> None:
        if event.dst_port not in {445, 139}:
            return
        rule = self.rules.get("wd-031")
        if not rule:
            return
        key = f"smb:{event.src_ip}"
        now = event.timestamp
        self._conn_counts.setdefault(key, [])
        self._conn_counts[key].append((now, ""))
        cutoff = now - timedelta(seconds=rule.window_seconds)
        self._conn_counts[key] = [(t, d) for (t, d) in self._conn_counts[key] if t > cutoff]
        if len(self._conn_counts[key]) >= (rule.threshold or 20):
            self._emit_alert(
                rule_id=rule.id, src_ip=event.src_ip, dst_ip=event.dst_ip, dst_port=event.dst_port,
                message=f"SMB brute force from {event.src_ip}: {len(self._conn_counts[key])} attempts in <{rule.window_seconds}s",
                event_count=len(self._conn_counts[key]))
            self._conn_counts[key] = []

    def _check_http_auth_brute(self, event: NetworkEvent) -> None:
        if event.dst_port not in {80, 443, 8080, 8443}:
            return
        rule = self.rules.get("wd-032")
        if not rule:
            return
        key = f"http:{event.src_ip}"
        now = event.timestamp
        self._conn_counts.setdefault(key, [])
        self._conn_counts[key].append((now, ""))
        cutoff = now - timedelta(seconds=rule.window_seconds)
        self._conn_counts[key] = [(t, d) for (t, d) in self._conn_counts[key] if t > cutoff]
        if len(self._conn_counts[key]) >= (rule.threshold or 40):
            self._emit_alert(
                rule_id=rule.id, src_ip=event.src_ip, dst_ip=event.dst_ip, dst_port=event.dst_port,
                message=f"HTTP auth brute force from {event.src_ip}: {len(self._conn_counts[key])} attempts in <{rule.window_seconds}s",
                event_count=len(self._conn_counts[key]))
            self._conn_counts[key] = []

    def _check_large_outbound(self, event: NetworkEvent) -> None:
        """Track large outbound transfers for data exfil detection."""
        if event.direction != "outbound" or not event.size_bytes:
            return
        key = event.src_ip
        now = event.timestamp
        self._bytes_window.setdefault(key, [])
        self._bytes_window[key].append((now, event.size_bytes))
        cutoff = now - timedelta(seconds=300)
        self._bytes_window[key] = [(t, b) for (t, b) in self._bytes_window[key] if t > cutoff]
        total = sum(b for _, b in self._bytes_window[key])
        rule = self.rules.get("wd-051")
        if rule and total > 100_000_000:
            self._emit_alert(
                rule_id=rule.id, src_ip=event.src_ip, dst_ip=event.dst_ip, dst_port=event.dst_port,
                message=f"Large outbound transfer: {total / 1_000_000:.1f}MB from {event.src_ip}",
                event_count=len(self._bytes_window[key]))

    # ── Batch detection (called periodically) ────────────────────────────────

    def run_batch_detection(self, connections: dict, conn_history: dict) -> list[DetectionAlert]:
        self._detect_lateral_movement(connections)
        self._detect_beaconing(connections, conn_history)
        return self.alerts[-50:]

    def _detect_lateral_movement(self, connections: dict) -> None:
        rule = self.rules.get("wd-002")
        if not rule:
            return
        internal_scanners: dict[str, set[str]] = defaultdict(set)
        for conn in connections.values():
            if getattr(conn, 'is_internal', False) and conn.total_connections >= 3:
                internal_scanners[conn.src_ip].add(conn.dst_ip)
        for src_ip, internal_targets in internal_scanners.items():
            if len(internal_targets) >= 5:
                self._emit_alert(
                    rule_id=rule.id, src_ip=src_ip, dst_ip="multiple-internal", dst_port=None,
                    message=f"Lateral movement sweep from {src_ip}: {len(internal_targets)} internal hosts",
                    event_count=len(internal_targets))

    def _detect_beaconing(self, connections: dict, conn_history: dict) -> None:
        rule = self.rules.get("wd-003")
        if not rule:
            return
        for conn in connections.values():
            key = f"{conn.dst_ip}:{conn.dst_port}"
            hist = conn_history.get(key, [])
            if len(hist) < 5:
                continue
            intervals = [hist[i+1] - hist[i] for i in range(len(hist)-1)]
            if not intervals:
                continue
            avg_interval = sum(intervals) / len(intervals)
            variance = sum((i - avg_interval)**2 for i in intervals) / len(intervals)
            std_dev = variance ** 0.5
            tol_ms = rule.interval_tolerance_ms or 5000.0
            if std_dev < (tol_ms / 1000.0) and avg_interval > 10:
                self._emit_alert(
                    rule_id=rule.id, src_ip=conn.src_ip, dst_ip=conn.dst_ip, dst_port=conn.dst_port,
                    message=f"C2 beaconing to {conn.dst_ip}:{conn.dst_port} (avg {avg_interval:.1f}s, std {std_dev:.2f}s)",
                    event_count=len(hist))

    # ── Alert emission ──────────────────────────────────────────────────────

    def _emit_alert(self, rule_id: str, src_ip: str, dst_ip: str,
                    dst_port: Optional[int], message: str, event_count: int) -> None:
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
        self._notify(alert)

    def _notify(self, alert: DetectionAlert) -> None:
        """Send alert through all notification channels."""
        from notifications import Notifier, AlertPayload
        payload = AlertPayload(
            rule_id=alert.rule_id, rule_name=alert.rule_name, severity=alert.severity,
            category=alert.category, message=alert.message, src_ip=alert.src_ip,
            dst_ip=alert.dst_ip, dst_port=alert.dst_port, timestamp=alert.timestamp.isoformat(),
            mitre_tactics=alert.mitre_tactics, mitre_techniques=alert.mitre_techniques,
            event_count=alert.event_count)
        notifier = Notifier()
        notifier.notify(payload)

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
        offset = len(self.alerts) - limit
        return [{
            "id": f"wd-{len(self.alerts) - i}",
            "rule_id": a.rule_id, "name": a.rule_name, "severity": a.severity,
            "category": a.category, "message": a.message,
            "src_ip": a.src_ip, "dst_ip": a.dst_ip, "dst_port": a.dst_port,
            "timestamp": a.timestamp.isoformat(),
            "mitre_tactics": a.mitre_tactics, "mitre_techniques": a.mitre_techniques,
            "event_count": a.event_count,
        } for i, a in enumerate(reversed(alerts))]

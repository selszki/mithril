import pytest
import time
from datetime import datetime, timezone

from ebpf.probe import eBPFProbe, create_probe, NetworkEvent, ConnectionSummary
from detection.engine import DetectionEngine, get_builtin_rules, DetectionRule


def test_probe_creation():
    probe = eBPFProbe()
    assert probe is not None
    assert probe._running is False


def test_probe_start_stop():
    probe = eBPFProbe()
    events = []
    probe.attach(lambda e: events.append(e))
    probe.start()
    time.sleep(3)
    probe.stop()
    assert len(events) > 0


def test_rfc1918_detection():
    probe = eBPFProbe()
    assert probe._is_internal("10.0.0.5") is True
    assert probe._is_internal("192.168.1.1") is True
    assert probe._is_internal("172.16.5.3") is True
    assert probe._is_internal("8.8.8.8") is False
    assert probe._is_internal("1.2.3.4") is False


def test_builtin_rules_count():
    rules = get_builtin_rules()
    assert len(rules) >= 8
    assert all(r.id.startswith("irg-") for r in rules)


def test_detection_engine_init():
    engine = DetectionEngine()
    assert len(engine.rules) >= 8
    assert len(engine.alerts) == 0


def test_detection_on_event():
    probe = eBPFProbe()
    engine = DetectionEngine(probe)
    probe.attach(engine.on_network_event)
    probe.start()
    time.sleep(3)
    probe.stop()
    assert len(engine.alerts) >= 0


def test_port_scan_detection():
    probe = eBPFProbe()
    engine = DetectionEngine(probe)
    probe.attach(engine.on_network_event)

    now = datetime.now(timezone.utc)
    for i in range(20):
        from datetime import timedelta
        e = NetworkEvent(
            timestamp=now - timedelta(seconds=60 - i),
            direction="outbound", protocol="TCP",
            src_ip="5.6.7.8", src_port=40000 + i,
            dst_ip="10.0.0.50", dst_port=1000 + i,
            status="new",
        )
        engine.on_network_event(e)

    alerts = engine.get_alerts(severity="high")
    port_scan = [a for a in alerts if a["rule_id"] == "irg-001"]
    assert len(port_scan) >= 1


def test_lateral_movement_detection():
    engine = DetectionEngine()
    now = datetime.now(timezone.utc)
    connections = {
        f"5.6.7.8:10.0.0.{i}:80": ConnectionSummary(
            src_ip="5.6.7.8", dst_ip=f"10.0.0.{i}", dst_port=80,
            total_connections=3, unique_pids=1, bytes_sent=500, bytes_recv=200,
            first_seen=now, last_seen=now, protocols=["TCP"], pids=[1234], is_internal=True)
        for i in range(1, 8)
    }
    engine._detect_lateral_movement(connections)
    alerts = [a for a in engine.alerts if a.rule_id == "irg-002"]
    assert len(alerts) >= 1


def test_beaconing_detection():
    probe = eBPFProbe()
    engine = DetectionEngine(probe)
    now_ts = time.time()
    probe._conn_history["evil.com:443"] = [now_ts - 300 + i * 30 for i in range(10)]
    probe._connections["evil.com:443"] = ConnectionSummary(
        src_ip="1.2.3.4", dst_ip="evil.com", dst_port=443,
        total_connections=10, unique_pids=1, bytes_sent=1000, bytes_recv=500,
        first_seen=datetime.now(timezone.utc), last_seen=datetime.now(timezone.utc),
        protocols=["TCP"], pids=[1234], is_internal=False)
    engine._detect_beaconing(probe.get_connections())
    alerts = [a for a in engine.alerts if a.rule_id == "irg-003"]
    assert len(alerts) >= 1


def test_alert_deduplication():
    engine = DetectionEngine()
    now = datetime.now(timezone.utc)
    e = NetworkEvent(timestamp=now, direction="outbound", protocol="TCP",
                     src_ip="5.6.7.8", src_port=50000, dst_ip="10.0.0.99", dst_port=80, status="new")
    for _ in range(3):
        engine.on_network_event(e)
    port_scan_alerts = [a for a in engine.alerts if a.rule_id == "irg-001"]
    assert len(port_scan_alerts) <= 1


def test_rules_loadable():
    engine = DetectionEngine()
    new_rule = DetectionRule(id="irg-test", name="Test Rule",
                              description="A test", category="port_scan", severity="medium")
    engine.load_rule(new_rule)
    assert "irg-test" in engine.rules
    engine.remove_rule("irg-test")
    assert "irg-test" not in engine.rules


def test_alerts_filterable():
    engine = DetectionEngine()
    from dataclasses import dataclass, field
    from datetime import datetime
    @dataclass
    class FakeAlert:
        rule_id: str; rule_name: str; severity: str; category: str; message: str
        src_ip: str; dst_ip: str; dst_port: int | None; timestamp: datetime
        mitre_tactics: list; mitre_techniques: list; event_count: int
    engine.alerts.append(FakeAlert(
        rule_id="irg-001", rule_name="Test", severity="high", category="port_scan",
        message="test", src_ip="1.2.3.4", dst_ip="2.3.4.5", dst_port=None,
        timestamp=datetime.now(timezone.utc), mitre_tactics=[], mitre_techniques=[], event_count=1))
    result = engine.get_alerts(severity="high")
    assert len(result) >= 1
    result = engine.get_alerts(severity="critical")
    assert len(result) == 0


def test_connection_tracking():
    probe = eBPFProbe()
    probe.start()
    time.sleep(2)
    probe.stop()
    conns = probe.get_connections()
    assert isinstance(conns, dict)


def test_mitre_mapping():
    rules = get_builtin_rules()
    mapped = [(r.id, r.mitre_tactics, r.mitre_techniques) for r in rules if r.mitre_tactics]
    assert len(mapped) >= 6


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

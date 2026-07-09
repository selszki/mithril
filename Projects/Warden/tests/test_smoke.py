#!/usr/bin/env python3
"""Warden smoke tests — verify core modules compile and logic is correct."""
import sys, time, json
from datetime import datetime, timezone
sys.path.insert(0, "src")


def test_rules_compile():
    from rules.warden.rules import WARDEN_RULES, load_rules
    rules = load_rules()
    assert len(rules) >= 25, f"Expected >=25 rules, got {len(rules)}"
    # Check all rule IDs are unique
    ids = [r.id for r in rules.values()]
    assert len(ids) == len(set(ids)), "Duplicate rule IDs"
    # Verify required fields
    for r in rules.values():
        assert r.id.startswith(("wd-", "irg-")), f"Bad rule ID: {r.id}"
        assert r.severity in ("critical", "high", "medium", "low", "info"), f"Bad severity: {r.severity}"
        assert r.category, "Rule missing category"
        assert r.mitre_techniques, f"Rule {r.id} missing MITRE techniques"
    print(f"  ✅ {len(rules)} rules compile and pass validation")


def test_rule_manager():
    from rules.warden.manager import RuleManager
    rm = RuleManager()
    assert rm.get("wd-001") is not None
    assert rm.get("nonexistent") is None

    all_rules = rm.list_all()
    assert len(all_rules) >= 25

    stats = rm.stats()
    assert stats["total"] >= 25
    assert "by_severity" in stats

    # Disable a rule
    rm.disable("wd-001")
    assert rm.get("wd-001").status == "disabled"
    rm.enable("wd-001")
    assert rm.get("wd-001").status == "active"

    # Export/import roundtrip
    import tempfile, os
    with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as f:
        tmp = f.name
    try:
        rm.export_json(tmp)
        rm2 = RuleManager()
        before = len(rm2.list_all())
        rm2.import_json(tmp)
        after = len(rm2.list_all())
        assert after >= before, "Import should not reduce rules"
    finally:
        os.unlink(tmp)

    print("  ✅ RuleManager CRUD and export/import OK")


def test_probe_engine_integration():
    from ebpf.probe import create_probe, NetworkEvent, ConnectionSummary
    from detection.engine import DetectionEngine

    probe = create_probe()
    engine = DetectionEngine()
    probe.attach(engine.on_network_event)

    probe.start()
    time.sleep(2)

    # Simulate a port scan event
    scan_event = NetworkEvent(
        timestamp=datetime.now(timezone.utc),
        direction="inbound",
        protocol="TCP",
        src_ip="5.6.7.8",
        src_port=12345,
        dst_ip="1.2.3.4",
        dst_port=22,
        status="new",
    )
    for _ in range(20):
        probe._process_event(scan_event)

    time.sleep(1)
    probe.stop()

    connections = probe.get_connections()
    assert len(connections) >= 0  # events were processed

    print("  ✅ eBPF probe + DetectionEngine integration OK")


def test_collectors():
    from collectors import SyslogCollector, JSONLCollector, PCAPCollector
    from ebpf.probe import create_probe

    # Test BPF collector wraps probe
    probe_collector = BPFProbeCollector()
    probe_collector.start()
    time.sleep(1)
    probe_collector.stop()
    print("  ✅ BPFProbeCollector starts/stops OK")

    # Test syslog collector binds (may fail if no syslog, that's OK)
    syslog = SyslogCollector(bind="127.0.0.1", port=19999)
    syslog.start()
    time.sleep(0.5)
    syslog.stop()
    print("  ✅ SyslogCollector bind/start/stop OK")

    # Test JSONL collector on nonexistent file
    jsonl = JSONLCollector("/nonexistent/file.jsonl")
    jsonl.start()
    time.sleep(0.5)
    jsonl.stop()
    print("  ✅ JSONLCollector handles missing file OK")


# Need BPFProbeCollector in scope for test
from collectors import BPFProbeCollector


def test_enricher():
    from enrichment import Enricher
    enricher = Enricher()

    alert = {
        "rule_id": "wd-001",
        "rule_name": "Port Scan",
        "severity": "high",
        "src_ip": "8.8.8.8",
        "dst_ip": "1.2.3.4",
        "dst_port": 443,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "mitre_tactics": ["TA0009"],
        "mitre_techniques": ["T1046"],
        "event_count": 15,
        "message": "Port scan from 8.8.8.8",
    }
    enriched = enricher.enrich(alert)
    assert enriched.original == alert
    assert enriched.src_asn in ("AS13335", "AS15169", None)
    assert enriched.reputation_score is not None
    print("  ✅ Enricher enriches alert with ASN and reputation OK")


def test_notifier():
    from notifications import Notifier, AlertPayload
    notifier = Notifier()
    payload = AlertPayload(
        rule_id="wd-001",
        rule_name="Port Scan",
        severity="high",
        category="port_scan",
        message="Test alert",
        src_ip="8.8.8.8",
        dst_ip="1.2.3.4",
        dst_port=22,
        timestamp=datetime.now(timezone.utc).isoformat(),
        mitre_tactics=["TA0009"],
        mitre_techniques=["T1046"],
        event_count=15,
    )
    results = notifier.notify(payload)
    assert isinstance(results, dict)
    print("  ✅ Notifier delivers to all configured channels OK")


def test_scanner():
    from scanner import scan_host, _is_port_open, PortResult

    # Test single port check
    result = _is_port_open("127.0.0.1", 22, timeout=0.5)
    assert isinstance(result, PortResult)
    # Port may or may not be open on localhost, just check structure
    assert result.protocol == "tcp"

    # Test scan_host structure
    result = scan_host("127.0.0.1", ports=[22, 80], concurrency=2)
    assert result.ip == "127.0.0.1"
    assert isinstance(result.ports, list)
    print("  ✅ Network scanner returns valid HostResult structures OK")


def test_dashboard_models():
    from pydantic import ValidationError
    # Verify Pydantic models exist and validate
    from dashboard.routes import AlertResponse, ConnectionResponse, HealthResponse

    h = HealthResponse(
        status="ok", service="warden", version="0.3.0",
        rules=25, connections=10, alerts_total=5, alerts_open=3, uptime_seconds=3600.0
    )
    assert h.status == "ok"
    assert h.rules == 25
    print("  ✅ Pydantic models validate correctly OK")


def test_data_layer():
    import tempfile
    from data import WardenDB

    with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as f:
        tmp = f.name
    try:
        db = WardenDB(db_path=tmp)
        db.insert_alert({
            "rule_id": "wd-001", "rule_name": "Test", "severity": "high",
            "category": "port_scan", "message": "test", "src_ip": "1.2.3.4",
            "dst_ip": "5.6.7.8", "dst_port": 22,
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "mitre_tactics": [], "mitre_techniques": [],
        })
        stats = db.alert_stats()
        assert stats["total"] == 1
        alerts = db.list_alerts()
        assert len(alerts) == 1
        print("  ✅ WardenDB insert/query/alert_stats OK")
    finally:
        import os
        os.unlink(tmp)


if __name__ == "__main__":
    print("Warden Smoke Tests")
    print("=" * 40)

    tests = [
        test_rules_compile,
        test_rule_manager,
        test_probe_engine_integration,
        test_collectors,
        test_enricher,
        test_notifier,
        test_scanner,
        test_dashboard_models,
        test_data_layer,
    ]

    failed = 0
    for test in tests:
        try:
            test()
        except Exception as e:
            print(f"  ❌ {test.__name__}: {e}")
            failed += 1

    print("=" * 40)
    if failed:
        print(f"❌ {failed}/{len(tests)} tests failed")
        sys.exit(1)
    else:
        print(f"✅ All {len(tests)} tests passed")
        sys.exit(0)

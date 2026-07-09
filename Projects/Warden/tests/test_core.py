"""Smoke tests for Warden core components."""
import sys
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from events import Event, EventType, ProbeType, Severity
from rules.engine import RuleEngine, SigmaParser, SigmaRule
from collector.collector import BPFEventConverter


def test_event_model():
    e = Event(
        timestamp=datetime.now(),
        probe_type=ProbeType.SYSCALL,
        event_type=EventType.FILE,
        pid=1234,
        uid=1000,
        syscall="openat",
        filename="/etc/passwd",
        severity="low",
    )
    assert e.pid == 1234
    assert e.syscall == "openat"
    d = e.to_dict()
    restored = Event.from_dict(d)
    assert restored.pid == e.pid


def test_bpf_converter():
    # Valid 532-byte struct for openat
    import struct
    now_ns = int(datetime.now().timestamp() * 1e9)
    fmt = "<IIII256s256sII"
    data = struct.pack(fmt, now_ns, 1234, 1000, 1000, b"/home/user", b"/tmp/file.txt", 0, 0o644)
    event = BPFEventConverter.parse_openat(data)
    assert event.pid == 1234
    assert event.uid == 1000
    assert event.filename == "/tmp/file.txt"


def test_sigma_parser():
    parser = SigmaParser()
    detection = {"selection": {"event_type": "execve"}}
    assert parser.parse_condition("selection", detection) is True


def test_sigma_rule_from_dict():
    d = {
        "id": "test-001",
        "title": "Test Rule",
        "description": "A test",
        "level": "high",
        "status": "stable",
        "author": "test",
        "date": "2026-01-01",
        "tags": ["process"],
        "detection": {"selection": {"event_type": "execve"}},
        "condition": "selection",
    }
    rule = SigmaRule.from_dict(d)
    assert rule.id == "test-001"
    assert rule.severity_obj == Severity.HIGH


def test_rule_engine_stats():
    import tempfile
    with tempfile.TemporaryDirectory() as tmpdir:
        rules_dir = Path(tmpdir) / "rules"
        rules_dir.mkdir()
        engine = RuleEngine(rules_dir=str(rules_dir))
        stats = engine.get_stats()
        assert stats["rules_loaded"] == 0
        assert "rules_dir" in stats

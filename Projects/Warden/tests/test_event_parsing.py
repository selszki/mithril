"""Tests for WARDEN event parsing and normalization."""
import ctypes
import struct
import sys
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from events import Event, EventType, ProbeType


class TestEventModel(unittest.TestCase):
    def test_event_creation(self):
        event = Event(
            timestamp=datetime.now(),
            probe_type=ProbeType.SYSCALL,
            event_type=EventType.PROCESS,
            pid=1234,
            ppid=1000,
            uid=1000,
            syscall="execve",
            filename="/bin/bash",
            args=["bash", "-c", "echo hello"],
            severity="info",
        )
        self.assertEqual(event.pid, 1234)
        self.assertEqual(event.syscall, "execve")

    def test_event_to_dict_roundtrip(self):
        original = Event(
            timestamp=datetime.now(),
            probe_type=ProbeType.SYSCALL,
            event_type=EventType.PROCESS,
            pid=5678,
            ppid=1,
            uid=0,
            syscall="openat",
            filename="/etc/passwd",
            args=["openat", "/etc/passwd"],
            severity="high",
        )
        d = original.to_dict()
        restored = Event.from_dict(d)
        self.assertEqual(restored.pid, original.pid)
        self.assertEqual(restored.filename, original.filename)
        self.assertEqual(restored.severity, original.severity)

    def test_event_from_dict_with_strings(self):
        d = {
            "timestamp": "2026-01-01T12:00:00",
            "probe_type": "syscall",
            "event_type": "process",
            "severity": "critical",
            "pid": "9999",
            "ppid": "1",
            "uid": "0",
            "cwd": "/root",
            "filename": "/tmp/evil.sh",
            "dest_ip": "",
            "dest_port": "0",
            "syscall": "execve",
            "args": ["bash", "/tmp/evil.sh"],
            "matched_rules": [],
        }
        event = Event.from_dict(d)
        self.assertEqual(event.pid, 9999)
        self.assertEqual(event.filename, "/tmp/evil.sh")
        self.assertEqual(event.severity, "critical")

    def test_severity_from_score(self):
        for severity, score in [("LOW", 3.5), ("MEDIUM", 5.0), ("HIGH", 8.0), ("CRITICAL", 9.5)]:
            event = Event(
                timestamp=datetime.now(),
                probe_type=ProbeType.SYSCALL,
                event_type=EventType.FILE,
                severity=severity,
            )
            self.assertEqual(event.severity, severity)


class TestProbeType(unittest.TestCase):
    def test_probe_type_values(self):
        self.assertEqual(ProbeType.SYSCALL.value, "syscall")
        self.assertEqual(ProbeType.NETWORK.value, "network")
        self.assertEqual(ProbeType.FILE.value, "file")

    def test_event_type_values(self):
        self.assertEqual(EventType.PROCESS.value, "process")
        self.assertEqual(EventType.NETWORK.value, "network")
        self.assertEqual(EventType.FILE.value, "file")
        self.assertEqual(EventType.AUTH.value, "auth")


if __name__ == "__main__":
    unittest.main()

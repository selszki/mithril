"""Tests for WARDEN Rule Engine — match the actual engine.py API."""
import os
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from events import Event, EventType, ProbeType
from rules.engine import RuleEngine, SigmaParser


class TestSigmaParser(unittest.TestCase):
    def test_parse_simple_condition(self):
        parser = SigmaParser()
        # Empty selection evaluates True (wildcard — no field constraints)
        detection = {"selection": {}}
        result = parser.parse_condition("selection", detection)
        self.assertTrue(result)

    def test_parse_not_condition(self):
        parser = SigmaParser()
        # selection=empty (True), filter has a field not in event_data (False)
        # → True AND NOT False = True
        detection = {"selection": {}, "filter": {"comm": "python"}}
        result = parser.parse_condition("selection and not filter", detection)
        self.assertTrue(result)


class TestRuleMatching(unittest.TestCase):
    def _make_engine(self, yaml_content: str) -> RuleEngine:
        with tempfile.TemporaryDirectory() as tmpdir:
            rules_dir = Path(tmpdir) / "rules"
            rules_dir.mkdir()
            rule_file = rules_dir / "test.yaml"
            rule_file.write_text(yaml_content)
            engine = RuleEngine(rules_dir=str(rules_dir))
            engine.load_rules()
            return engine

    def test_load_rule(self):
        yaml_content = """
title: Test Exec Detection
id: test-exec-001
description: Detects exec from /tmp
level: high
category: process
product: linux
detection:
  selection:
    event_type: execve
    filename|contains: /tmp/
  condition: selection
"""
        engine = self._make_engine(yaml_content)
        self.assertEqual(len(engine.rules), 1)
        self.assertEqual(engine.rules[0].id, "test-exec-001")

    def test_match_event_no_match(self):
        yaml_content = """
title: Suspicious Exec
id: test-exec-002
level: high
category: process
product: linux
detection:
  selection:
    event_type: execve
    filename|contains: /tmp/
  condition: selection
"""
        engine = self._make_engine(yaml_content)
        event = Event(
            timestamp=datetime.now(),
            probe_type=ProbeType.SYSCALL,
            event_type=EventType.PROCESS,
            pid=1234,
            ppid=1000,
            uid=1000,
            syscall="execve",
            filename="/bin/ls",
            args=["ls"],
            severity="info",
        )
        matches = engine.match_event(event)
        self.assertEqual(len(matches), 0)  # /bin/ls does not contain /tmp/

    def test_stats_tracking(self):
        yaml_content = """
title: Stats Test
id: test-stats-001
level: low
category: process
product: linux
detection:
  selection:
    event_type: execve
  condition: selection
"""
        engine = self._make_engine(yaml_content)
        stats = engine.get_stats()
        self.assertEqual(stats["rules_loaded"], 1)


if __name__ == "__main__":
    unittest.main()

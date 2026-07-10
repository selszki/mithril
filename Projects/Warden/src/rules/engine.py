"""WARDEN - Sigma Rule Engine.

Parses Sigma YAML rules and matches events against them.
"""

from __future__ import annotations

import logging
import os
import re
import time
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Optional

import yaml

from events import Event, EventType, Severity


logger = logging.getLogger(__name__)


# Map Sigma status to our status
SIGMA_STATUS_MAP = {
    "stable": "stable",
    "test": "test",
    "experimental": "experimental",
    "deprecated": "deprecated",
}

# Map Sigma level to severity
SIGMA_LEVEL_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
    "info": Severity.INFO,
}


@dataclass
class SigmaRule:
    """A parsed Sigma rule."""
    id: str
    title: str
    description: str
    status: str
    author: str
    date: str
    tags: list[str]
    detection: dict[str, Any]
    condition: str
    level: str
    falsepositives: list[str] = field(default_factory=list)
    filename: str = ""
    
    # Computed
    severity_obj: Severity = Severity.INFO
    
    def __post_init__(self):
        self.severity_obj = SIGMA_LEVEL_MAP.get(self.level.lower(), Severity.INFO)

    @classmethod
    def from_dict(cls, d: dict, filename: str = "") -> "SigmaRule":
        """Create from parsed YAML dict."""
        return cls(
            id=d.get("id", ""),
            title=d.get("title", ""),
            description=d.get("description", ""),
            status=d.get("status", "unknown"),
            author=d.get("author", ""),
            date=d.get("date", ""),
            tags=d.get("tags", []),
            detection=d.get("detection", {}),
            condition=d.get("condition", ""),
            level=d.get("level", "info"),
            falsepositives=d.get("falsepositives", []),
            filename=filename,
        )


@dataclass
class RuleMatch:
    """Result of a rule match."""
    rule: SigmaRule
    event: Event
    matched_selection: str = ""
    timestamp: datetime = field(default_factory=datetime.now)


class SigmaParser:
    """Parses Sigma condition expressions."""
    
    # Supported operators
    OPERATORS = {
        "equals": "==",
        "endswith": "endswith",
        "startswith": "startswith",
        "contains": "contains",
        "all": "all",
        "any": "any",
        "of": "of",
    }
    
    def parse_condition(
        self,
        condition: str,
        detection: dict[str, Any],
        event_data: dict[str, Any] | None = None,
    ) -> bool:
        """Parse and evaluate a Sigma condition against event data."""
        condition = condition.strip()
        event_data = event_data if event_data is not None else {}

        # Handle simple selection (condition: selection)
        if condition in detection:
            return self._evaluate_selection(detection[condition], event_data)

        # Handle 'not' operator
        if condition.startswith("not "):
            sub_condition = condition[4:]
            return not self.parse_condition(sub_condition, detection, event_data)

        # Handle 'and' / 'or' operators
        if " and " in condition:
            parts = condition.split(" and ")
            return all(self.parse_condition(p, detection, event_data) for p in parts)

        if " or " in condition:
            parts = condition.split(" or ")
            return any(self.parse_condition(p, detection, event_data) for p in parts)

        # Handle 'all of' pattern
        if condition.startswith("all of "):
            pattern = condition[7:].strip()
            if pattern == "selection":
                selections = [v for k, v in detection.items() if k != "condition"]
                return all(self._evaluate_selection(s, event_data) for s in selections)

        # Handle 'any of' pattern
        if condition.startswith("any of "):
            pattern = condition[7:].strip()
            if pattern == "selection":
                selections = [v for k, v in detection.items() if k != "condition"]
                return any(self._evaluate_selection(s, event_data) for s in selections)

        return False

    def _evaluate_selection(self, selection: dict[str, Any], _event_data: dict) -> bool:
        """Evaluate a selection dict against event data."""
        if not selection:
            return True
        
        # Simple key-value checks
        for key, value in selection.items():
            if key == "condition":
                continue
            
            # Handle '|contains' modifier
            if isinstance(key, str) and "|contains" in key:
                field_name = key.split("|contains")[0]
                event_value = _event_data.get(field_name, "")
                if isinstance(value, str) and isinstance(event_value, str):
                    if value.lower() not in event_value.lower():
                        return False
            
            # Handle '|startswith' modifier
            elif isinstance(key, str) and "|startswith" in key:
                field_name = key.split("|startswith")[0]
                event_value = _event_data.get(field_name, "")
                if isinstance(value, str) and isinstance(event_value, str):
                    if not event_value.lower().startswith(value.lower()):
                        return False
            
            # Handle '|endswith' modifier
            elif isinstance(key, str) and "|endswith" in key:
                field_name = key.split("|endswith")[0]
                event_value = _event_data.get(field_name, "")
                if isinstance(value, str) and isinstance(event_value, str):
                    if not event_value.lower().endswith(value.lower()):
                        return False
            
            # Handle list values (OR semantics)
            elif isinstance(value, list):
                event_value = _event_data.get(key, "")
                if isinstance(event_value, str):
                    if not any(v.lower() in event_value.lower() for v in value):
                        return False
            
            # Handle direct equality
            else:
                event_value = _event_data.get(key)
                if event_value is None:
                    # Field missing in event - cannot match a positive constraint.
                    return False
                if str(value).lower() != str(event_value).lower():
                    return False
        
        return True


class RuleEngine:
    """Rule engine for matching events against Sigma rules."""
    
    def __init__(self, rules_dir: str = "/etc/warden/rules"):
        """Initialize rule engine.
        
        Args:
            rules_dir: Directory containing Sigma YAML rules
        """
        self.rules_dir = Path(rules_dir)
        self.rules: list[SigmaRule] = []
        self._parser = SigmaParser()
        self._last_load = 0.0
        self._dedup_cache: dict[str, float] = {}  # rule_id -> last match time
        self._dedup_window = 300.0  # 5 minutes
        
        self._loaded = False

    def load_rules(self) -> int:
        """Load all Sigma rules from rules directory.
        
        Returns:
            Number of rules loaded
        """
        if not self.rules_dir.exists():
            logger.warning("Rules directory does not exist: %s", self.rules_dir)
            return 0
        
        self.rules = []
        loaded = 0
        
        for file_path in self.rules_dir.glob("*.yaml"):
            try:
                with open(file_path, 'r') as f:
                    data = yaml.safe_load(f)
                
                if data:
                    rule = SigmaRule.from_dict(data, filename=str(file_path))
                    self.rules.append(rule)
                    loaded += 1
            except Exception as e:
                logger.error("Failed to load rule %s: %s", file_path, e)
        
        logger.info("Loaded %d rules from %s", loaded, self.rules_dir)
        self._last_load = time.time()
        self._loaded = True
        
        return loaded

    def reload_if_stale(self) -> None:
        """Reload rules if directory mtime is newer than last load."""
        if not self._loaded:
            self.load_rules()
            return
        
        try:
            mtime = self.rules_dir.stat().st_mtime
            if mtime > self._last_load:
                logger.info("Rules directory changed, reloading...")
                self.load_rules()
        except OSError:
            pass

    def match_event(self, event: Event) -> list[RuleMatch]:
        """Match an event against all rules.
        
        Args:
            event: Event to match
            
        Returns:
            List of rule matches
        """
        self.reload_if_stale()
        
        matches = []
        event_data = self._event_to_dict(event)
        
        for rule in self.rules:
            try:
                if self._match_rule(rule, event_data, event):
                    matches.append(RuleMatch(
                        rule=rule,
                        event=event,
                        timestamp=datetime.now(),
                    ))
                    event.matched_rules.append(rule.id)
            except Exception as e:
                logger.debug("Error matching rule %s: %s", rule.id, e)
        
        return matches

    def _match_rule(self, rule: SigmaRule, event_data: dict, event: Event) -> bool:
        """Match a single rule against event data."""
        # Check dedup
        dedup_key = f"{rule.id}:{event.pid}"
        last_match = self._dedup_cache.get(dedup_key, 0)
        if time.time() - last_match < self._dedup_window:
            return False
        
        # Parse condition
        result = self._parser.parse_condition(rule.condition, rule.detection, event_data)
        
        if result:
            # Update dedup cache
            self._dedup_cache[dedup_key] = time.time()
            
            # Evaluate actual event data
            return self._evaluate_condition(rule, event_data)
        
        return False

    def _evaluate_condition(self, rule: SigmaRule, event_data: dict) -> bool:
        """Evaluate rule condition against event data."""
        detection = rule.detection.copy()
        condition = rule.condition
        
        # Handle simple field matches in selection
        for sel_name, sel_data in detection.items():
            if sel_name == "condition":
                continue
            
            if isinstance(sel_data, dict):
                # Check each field in selection
                for field_name, expected in sel_data.items():
                    actual = self._get_event_field(event_data, field_name)
                    
                    # Handle contains modifier
                    if isinstance(field_name, str) and "|contains" in field_name:
                        base_field = field_name.split("|contains")[0]
                        actual = self._get_event_field(event_data, base_field)
                        if actual is None:
                            return False
                        if isinstance(expected, str) and isinstance(actual, str):
                            if expected.lower() not in actual.lower():
                                return False
                        elif isinstance(expected, list):
                            found = False
                            for exp in expected:
                                if isinstance(exp, str) and isinstance(actual, str):
                                    if exp.lower() in actual.lower():
                                        found = True
                                        break
                            if not found:
                                return False
                        continue
                    
                    if actual is None:
                        return False
                    
                    if isinstance(expected, list):
                        if str(actual) not in [str(e) for e in expected]:
                            return False
                    else:
                        if str(actual).lower() != str(expected).lower():
                            return False
        
        return True

    def _get_event_field(self, event_data: dict, field_name: str) -> Optional[str]:
        """Get a field value from event data."""
        field_map = {
            "syscall": "syscall",
            "filename": "filename",
            "dest_ip": "dest_ip",
            "dest_port": "dest_port",
            "pid": "pid",
            "ppid": "ppid",
            "uid": "uid",
            "cwd": "cwd",
            "args": "args",
        }
        
        internal_name = field_map.get(field_name, field_name)
        value = event_data.get(internal_name)
        
        if value is None and internal_name == "syscall":
            # Map event_type to syscall for matching
            return event_data.get("event_type", "")
        
        return str(value) if value is not None else None

    def _event_to_dict(self, event: Event) -> dict:
        """Convert Event to flat dict for matching."""
        return {
            "timestamp": event.timestamp.isoformat(),
            "probe_type": event.probe_type.value if hasattr(event.probe_type, 'value') else str(event.probe_type),
            "event_type": event.event_type.value if hasattr(event.event_type, 'value') else str(event.event_type),
            "severity": event.severity,
            "pid": str(event.pid),
            "ppid": str(event.ppid),
            "uid": str(event.uid),
            "cwd": event.cwd,
            "filename": event.filename,
            "dest_ip": event.dest_ip,
            "dest_port": str(event.dest_port),
            "syscall": event.syscall,
            "args": " ".join(event.args),
        }

    def get_stats(self) -> dict[str, Any]:
        """Get rule engine statistics."""
        return {
            "rules_loaded": len(self.rules),
            "rules_dir": str(self.rules_dir),
            "dedup_window_seconds": self._dedup_window,
            "cached_rules": len(self._dedup_cache),
        }

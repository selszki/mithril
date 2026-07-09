#!/usr/bin/env python3
"""Rule Manager — CRUD operations for detection rules, YAML/JSON import/export."""
import json, yaml, hashlib
from pathlib import Path
from typing import Optional
from dataclasses import asdict, fields

from .rules import WARDEN_RULES, DetectionRule, load_rules


class RuleManager:
    """Manage detection rules — load, save, validate, diff."""

    def __init__(self, rules_dir: Optional[str] = None):
        self._rules: dict[str, DetectionRule] = load_rules()
        self.rules_dir = Path(rules_dir) if rules_dir else None

    def get(self, rule_id: str) -> Optional[DetectionRule]:
        return self._rules.get(rule_id)

    def add(self, rule: DetectionRule) -> None:
        self._rules[rule.id] = rule

    def remove(self, rule_id: str) -> bool:
        return self._rules.pop(rule_id, None) is not None

    def enable(self, rule_id: str) -> None:
        if rule_id in self._rules:
            self._rules[rule_id].status = "active"

    def disable(self, rule_id: str) -> None:
        if rule_id in self._rules:
            self._rules[rule_id].status = "disabled"

    def list_all(self) -> list[DetectionRule]:
        return list(self._rules.values())

    def list_active(self) -> list[DetectionRule]:
        return [r for r in self._rules.values() if r.status == "active"]

    def list_by_category(self, category: str) -> list[DetectionRule]:
        return [r for r in self._rules.values() if r.category == category]

    def list_by_severity(self, severity: str) -> list[DetectionRule]:
        return [r for r in self._rules.values() if r.severity == severity]

    def export_json(self, path: str) -> None:
        """Export all rules to JSON file."""
        rules_data = [asdict(r) for r in self._rules.values()]
        Path(path).write_text(json.dumps(rules_data, indent=2))

    def export_yaml(self, path: str) -> None:
        """Export all rules to YAML file."""
        rules_data = [asdict(r) for r in self._rules.values()]
        Path(path).write_text(yaml.dump(rules_data, default_flow_style=False))

    def import_json(self, path: str) -> int:
        """Import rules from JSON file. Returns count of imported rules."""
        data = json.loads(Path(path).read_text())
        count = 0
        for item in data:
            # Only pass fields that are valid __init__ params for DetectionRule
            valid_fields = {f.name for f in fields(DetectionRule)}
            filtered = {k: v for k, v in item.items() if k in valid_fields}
            rule = DetectionRule(**filtered)
            self.add(rule)
            count += 1
        return count

    def import_yaml(self, path: str) -> int:
        """Import rules from YAML file. Returns count of imported rules."""
        data = yaml.safe_load(Path(path).read_text())
        count = 0
        for item in data:
            rule = DetectionRule(**item)
            self.add(rule)
            count += 1
        return count

    def reload(self) -> None:
        """Reload builtin rules, discarding any dynamic additions."""
        self._rules = load_rules()

    def rule_fingerprint(self, rule: DetectionRule) -> str:
        """Stable fingerprint for rule deduplication across imports."""
        key_data = f"{rule.id}:{rule.name}:{rule.category}:{rule.severity}"
        return hashlib.sha256(key_data.encode()).hexdigest()[:16]

    def stats(self) -> dict:
        """Return rule statistics."""
        all_rules = list(self._rules.values())
        by_severity = {}
        by_category = {}
        by_status = {}
        for r in all_rules:
            by_severity[r.severity] = by_severity.get(r.severity, 0) + 1
            by_category[r.category] = by_category.get(r.category, 0) + 1
            by_status[r.status] = by_status.get(r.status, 0) + 1
        return {
            "total": len(all_rules),
            "by_severity": by_severity,
            "by_category": by_category,
            "by_status": by_status,
        }
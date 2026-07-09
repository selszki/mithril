"""
Correlation Rules Engine — MITRHIL Operator
Evaluates correlation rules against incoming alerts and auto-links/groups them.
"""
import re, hashlib
from typing import Optional
from core.alerter import link_alerts, create_alert, get_alerts
from core.models import Alert, AlertSeverity, AlertSource, Product, CorrelationRule

_rules: dict[str, CorrelationRule] = {}

def create_rule(user_id: str, name: str, conditions: list[dict], severity: AlertSeverity, description: str = "", action: str = "CREATE_LINKED_ALERT") -> CorrelationRule:
    rule_id = hashlib.sha256(f"{user_id}{name}{len(conditions)}".encode()).hexdigest()[:12]
    rule = CorrelationRule(
        id=f"rule-{rule_id}",
        user_id=user_id,
        name=name,
        description=description,
        conditions=conditions,
        severity=severity,
        action=action,
        enabled=True,
    )
    _rules[rule.id] = rule
    return rule

def _matches_condition(alert: Alert, condition: dict) -> bool:
    field = condition.get("field", "")
    op = condition.get("op", "eq")
    value = condition.get("value", "")

    field_val = getattr(alert, field, None) or alert.raw.get(field, "")
    if isinstance(field_val, list):
        field_val = " ".join(str(v) for v in field_val)

    if op == "eq":
        return str(field_val).lower() == str(value).lower()
    elif op == "neq":
        return str(field_val).lower() != str(value).lower()
    elif op == "contains":
        return str(value).lower() in str(field_val).lower()
    elif op == "regex":
        try:
            return bool(re.search(str(value), str(field_val)))
        except re.error:
            return False
    elif op == "gt":
        return float(field_val or 0) > float(value)
    elif op == "lt":
        return float(field_val or 0) < float(value)
    elif op == "in":
        return str(field_val).lower() in [v.lower() for v in value]
    return False

def _matches_rule(alert: Alert, rule: CorrelationRule) -> bool:
    results = [_matches_condition(alert, c) for c in rule.conditions]
    if rule.condition_logic == "AND":
        return all(results)
    return any(results)

def evaluate_rule(alert: Alert) -> Optional[CorrelationRule]:
    user_rules = [r for r in _rules.values() if r.user_id == alert.user_id and r.enabled]
    for rule in user_rules:
        if _matches_rule(alert, rule):
            return rule
    return None

def process_alert_through_rules(alert: Alert) -> list[str]:
    triggered = []
    rule = evaluate_rule(alert)
    if not rule:
        return triggered

    if rule.action == "CREATE_LINKED_ALERT":
        recent = get_alerts(alert.user_id, product=alert.product, limit=50)
        for candidate in recent:
            if candidate.id != alert.id and _matches_rule(candidate, rule):
                link_alerts(alert.id, candidate.id)
                triggered.append(f"Linked {alert.id} <-> {candidate.id}")
    elif rule.action == "ESCALATE_SEVERITY":
        alert.severity = AlertSeverity.CRITICAL
        triggered.append(f"Escalated to CRITICAL by rule {rule.id}")
    elif rule.action == "DISMISS":
        alert.dismissed = True
        triggered.append(f"Dismissed by rule {rule.id}")

    return triggered

def list_rules(user_id: str) -> list[CorrelationRule]:
    return [r for r in _rules.values() if r.user_id == user_id]

def delete_rule(user_id: str, rule_id: str) -> bool:
    if rule_id in _rules and _rules[rule_id].user_id == user_id:
        del _rules[rule_id]
        return True
    return False

if __name__ == "__main__":
    from core.alerter import create_alert
    from core.models import AlertCreate, AlertSource
    user_id = "test-user"

    rule = create_rule(
        user_id=user_id,
        name="Brute Force Detection",
        description="Detects multiple failed logins from same IP",
        conditions=[
            {"field": "tags", "op": "contains", "value": "auth"},
            {"field": "tags", "op": "contains", "value": "fail"},
            {"field": "severity", "op": "eq", "value": "HIGH"},
        ],
        severity=AlertSeverity.HIGH,
        action="CREATE_LINKED_ALERT",
    )
    print(f"[+] Rule created: {rule.id} | {rule.name}")

    alert_data = AlertCreate(
        product=Product.REDFLAG, source=AlertSource.REDFLAG,
        severity=AlertSeverity.HIGH, title="Failed login attempt",
        description="IP 1.2.3.4 failed 5 logins", tags=["auth", "fail"],
    )
    a = create_alert(user_id, alert_data)
    actions = process_alert_through_rules(a)
    print(f"    Rule evaluated: {actions}")
    print(f"    Rules active: {len(list_rules(user_id))}")
    print(f"    DELETE rule: {delete_rule(user_id, rule.id)}")

#!/usr/bin/env python3
"""
Sentinel Detection Engine — Sigma Rule Processing + Anomaly Correlation
Processes normalized OCSF events against detection rules, generates alerts.
Supports Sigma rules (YAML) + custom correlation rules.
"""
import re, json, os
from datetime import datetime, timezone, timedelta
from typing import Optional
from dataclasses import dataclass
import sqlite3

from shared.models import OCSFEvent, DetectionRule


# ── Sigma Rule Evaluation ─────────────────────────────────────────────────────

def _field_get(event: dict, path: str):
    """
    Get a nested field from an OCSF event dict using dot notation.
    e.g. "actor.name", "src_endpoint.ip"
    Handles JSON-serialized sub-objects.
    """
    parts = path.split(".")
    val = event
    for i, part in enumerate(parts):
        if val is None:
            return None
        # Check if this part is a JSON string stored in the DB
        if isinstance(val, str):
            try:
                val = json.loads(val)
            except json.JSONDecodeError:
                return None
        if isinstance(val, dict):
            val = val.get(part)
        elif hasattr(val, part):
            val = getattr(val, part)
        else:
            return None
    return val


def _match_condition(event: dict, condition: dict) -> bool:
    """Evaluate a single Sigma condition against an event."""
    field = condition.get("field", "")
    value = condition.get("value", "")
    op = condition.get("op", "equals")
    negated = condition.get("negated", False)

    actual = _field_get(event, field)

    # None handling
    if actual is None and op not in ("exists", "not_exists"):
        return negated  # None fails comparisons unless op is exists

    matched = False
    if op in ("equals", "eq"):
        matched = str(actual or "").lower() == str(value).lower()
    elif op == "contains":
        matched = str(value).lower() in str(actual or "").lower()
    elif op == "regex":
        try:
            matched = bool(re.search(str(value), str(actual or "")))
        except re.error:
            matched = False
    elif op == "gt":
        matched = float(actual or 0) > float(value)
    elif op == "lt":
        matched = float(actual or 0) < float(value)
    elif op == "exists":
        matched = actual is not None
    elif op == "not_exists":
        matched = actual is None
    elif op in ("in", "any"):
        matched = str(actual or "").lower() in [str(v).lower() for v in value]

    return not matched if negated else matched


def evaluate_sigma(event: dict, rule: DetectionRule) -> tuple[bool, list[str]]:
    """
    Evaluate a Sigma rule against a plain dict event.
    Returns (matched, matched_conditions).
    """
    try:
        sigma_rule = json.loads(rule.sigma_rule) if isinstance(rule.sigma_rule, str) else rule.sigma_rule
    except json.JSONDecodeError:
        sigma_rule = {}

    if not sigma_rule:
        return False, []

    selection = sigma_rule.get("selection", {})
    filter_expr = sigma_rule.get("filter", [])

    matched_conditions = []
    all_match = True

    for field_path, expected in selection.items():
        actual = _field_get(event, field_path)
        if isinstance(expected, list):
            matched = str(actual or "").lower() in [str(v).lower() for v in expected]
        else:
            matched = str(actual or "").lower() == str(expected).lower()
        if not matched:
            all_match = False
        else:
            matched_conditions.append(field_path)

    return all_match, matched_conditions


def severity_from_sigma(tags: list[str]) -> str:
    """Derive severity from Sigma rule tags."""
    tag_lower = [t.lower() for t in tags]
    if "attack.impact" in tag_lower or "attack.exfiltration" in tag_lower:
        return "critical"
    if "attack.lateral_movement" in tag_lower:
        return "high"
    if "attack.privilege_escalation" in tag_lower:
        return "high"
    if "attack.initial_access" in tag_lower:
        return "medium"
    return "medium"


# ── MITRE ATT&CK Mapping ───────────────────────────────────────────────────────

MITRE_TACTICS = {
    "reconnaissance": ["attack.reconnaissance"],
    "resource_development": ["attack.resource_development"],
    "initial_access": ["attack.initial_access"],
    "execution": ["attack.execution"],
    "persistence": ["attack.persistence"],
    "privilege_escalation": ["attack.privilege_escalation"],
    "defense_evasion": ["attack.defense_evasion"],
    "credential_access": ["attack.credential_access"],
    "discovery": ["attack.discovery"],
    "lateral_movement": ["attack.lateral_movement"],
    "collection": ["attack.collection"],
    "command_and_control": ["attack.command_and_control"],
    "exfiltration": ["attack.exfiltration"],
    "impact": ["attack.impact"],
}


def mitre_from_tags(tags: list[str]) -> tuple[list[str], list[str]]:
    """Extract MITRE tactics and techniques from Sigma tags."""
    tactics, techniques = [], []
    for tag in tags:
        tag_lower = tag.lower()
        for tactic, prefix_list in MITRE_TACTICS.items():
            if any(tag_lower.startswith(p) for p in prefix_list):
                if tactic not in tactics:
                    tactics.append(tactic)
                techniques.append(tag)
                break
    return tactics, techniques


# ── Built-in Detection Rules ───────────────────────────────────────────────────

BUILTIN_RULES: list[DetectionRule] = [
    DetectionRule(
        id="sig-ssh-brute",
        name="SSH Brute Force Detection",
        description="Multiple failed SSH login attempts from same source IP",
        severity="high",
        tags=["attack.credential_access", "attack.brute_force"],
        mitre_tactics=["credential_access"],
        mitre_techniques=["T1110"],
    ),
    DetectionRule(
        id="sig-sql-injection",
        name="SQL Injection Attempt",
        description="HTTP request with SQL injection patterns in URI or body",
        severity="critical",
        tags=["attack.initial_access", "attack.injection"],
        mitre_tactics=["initial_access"],
        mitre_techniques=["T1190"],
    ),
    DetectionRule(
        id="sig-xss-attempt",
        name="XSS Attempt Detected",
        description="Cross-site scripting patterns in HTTP request",
        severity="high",
        tags=["attack.initial_access", "attack.xss"],
        mitre_tactics=["initial_access"],
        mitre_techniques=["T1190"],
    ),
    DetectionRule(
        id="sig-csrf-token-exposure",
        name="CSRF Token in URL",
        description="CSRF token appears in URL query string (should be in header/body only)",
        severity="medium",
        tags=["attack.credential_access"],
        mitre_tactics=["credential_access"],
        mitre_techniques=["T1189"],
    ),
    DetectionRule(
        id="sig-cloudtrail-console-login-failure",
        name="AWS Console Login Failure",
        description="Failed AWS console login attempt",
        severity="medium",
        tags=["attack.credential_access"],
        mitre_tactics=["credential_access"],
        mitre_techniques=["T1078"],
    ),
    DetectionRule(
        id="sig-cloudtrail-admin-actions",
        name="Sensitive AWS Admin Actions",
        description="User management, security group, or bucket policy changes",
        severity="high",
        tags=["attack.impact"],
        mitre_tactics=["impact"],
        mitre_techniques=["T1485"],
    ),
    DetectionRule(
        id="sig-github-security-alert",
        name="GitHub Security Alert Triggered",
        description="GitHub security advisory or vulnerability alert",
        severity="high",
        tags=["attack.impact"],
        mitre_tactics=["impact"],
        mitre_techniques=["T1190"],
    ),
    DetectionRule(
        id="sig-http-403-threshold",
        name="Excessive HTTP 403 Responses",
        description="High rate of HTTP 403 responses indicates enumeration or probing",
        severity="medium",
        tags=["attack.reconnaissance"],
        mitre_tactics=["reconnaissance"],
        mitre_techniques=["T1595"],
    ),
    DetectionRule(
        id="sig-port-scan",
        name="Port Scan Detected",
        description="Single source hitting many ports on same host",
        severity="high",
        tags=["attack.discovery", "attack.reconnaissance"],
        mitre_tactics=["discovery", "reconnaissance"],
        mitre_techniques=["T1046"],
    ),
    DetectionRule(
        id="sig-network-lateral-move",
        name="Lateral Movement via Internal Network",
        description="Network connection from internal workstation to internal server",
        severity="high",
        tags=["attack.lateral_movement"],
        mitre_tactics=["lateral_movement"],
        mitre_techniques=["T1021"],
    ),
]


# ── Anomaly Detection ────────────────────────────────────────────────────────

@dataclass
class AnomalyScore:
    ip: str
    score: int          # 0-100
    indicators: list[str]
    severity: str      # low/medium/high/critical
    event_count: int


def compute_anomaly_scores(
    events: list[dict],
    window_hours: int = 1,
    threshold_score: int = 50,
) -> list[AnomalyScore]:
    """
    Compute per-IP anomaly scores over a time window.
    Looks for: port scan patterns, brute force, enumeration, unusual ports.
    """
    from collections import defaultdict

    ip_events: dict[str, list[dict]] = defaultdict(list)
    for ev in events:
        try:
            actor_json = ev.get("actor_json", "{}")
            if isinstance(actor_json, str):
                actor = json.loads(actor_json)
            else:
                actor = actor_json or {}
        except (json.JSONDecodeError, TypeError):
            actor = {}
        ip = actor.get("ip") or ""
        if ip:
            ip_events[ip].append(ev)

    scores = []
    for ip, evs in ip_events.items():
        if len(evs) < 5:
            continue  # Need volume for anomaly detection

        indicators = []
        score = 0

        # Port diversity (port scan indicator)
        ports = set()
        for ev in evs:
            try:
                src_ep = json.loads(ev.get("src_endpoint_json", "{}"))
                dst_ep = json.loads(ev.get("dst_endpoint_json", "{}"))
            except (json.JSONDecodeError, TypeError):
                src_ep = {}
                dst_ep = {}
            if dst_ep.get("port"):
                ports.add(dst_ep["port"])
        if len(ports) > 10:
            indicators.append(f"port_diversity:{len(ports)}")
            score += min(40, len(ports) * 2)

        # Multiple 403s (enumeration)
        statuses_403 = sum(
            int(ev.get("status_code") == "403") for ev in evs
            if ev.get("status_code")
        )
        if statuses_403 > 10:
            indicators.append(f"http_403_threshold:{statuses_403}")
            score += min(30, statuses_403)

        # Failed auth events
        failed = sum(
            1 for ev in evs
            if ev.get("status") == "failure" and "auth" in ev.get("event_type", "").lower()
        )
        if failed > 5:
            indicators.append(f"failed_auth:{failed}")
            score += min(30, failed * 4)

        # Event type diversity (reconnaissance)
        event_types = len(set(ev.get("event_type") for ev in evs))
        if event_types > 20:
            indicators.append(f"event_diversity:{event_types}")
            score += min(20, event_types)

        if score >= threshold_score:
            severity = "critical" if score >= 80 else "high" if score >= 60 else "medium"
            scores.append(AnomalyScore(
                ip=ip, score=min(100, score), indicators=indicators,
                severity=severity, event_count=len(evs),
            ))

    scores.sort(key=lambda x: x.score, reverse=True)
    return scores


# ── Alert Suppression ─────────────────────────────────────────────────────────

SUPPRESSION_WINDOWS = {
    "sig-ssh-brute": 3600,      # 1 hour
    "sig-sql-injection": 300,  # 5 min — don't suppress critical
    "sig-xss-attempt": 600,    # 10 min
    "sig-csrf-token-exposure": 86400,  # 24h
}


def should_suppress(rule_id: str, source_ip: str, db_path: str, window: int = 3600) -> bool:
    """Check if a similar alert was fired recently."""
    conn = sqlite3.connect(db_path)
    cur = conn.cursor()
    cur.execute("""
        SELECT id FROM alerts
        WHERE rule_id = ? AND status != 'resolved'
        AND created_at > datetime('now', '-' || ? || ' seconds')
    """, (rule_id, window))
    row = cur.fetchone()
    conn.close()
    return row is not None


# ── Detection Entry Point ─────────────────────────────────────────────────────

def detect(event: OCSFEvent, rules: list[DetectionRule], db_path: str = "/tmp/sentinel.db") -> list[dict]:
    """
    Run all enabled detection rules against an event.
    Returns list of alert dicts for any rule that matched.
    """
    from storage.sqlite_backend import init_db
    init_db(db_path)

    ev_dict = event.model_dump()
    alerts = []

    for rule in rules:
        matched, _ = evaluate_sigma(ev_dict, rule)
        if not matched:
            continue

        # Suppression check
        window = SUPPRESSION_WINDOWS.get(rule.id, 3600)
        if should_suppress(rule.id, "", db_path, window):
            continue

        alerts.append({
            "rule_id": rule.id,
            "rule_name": rule.name,
            "severity": rule.severity,
            "message": f"{rule.name}: {rule.description}",
            "mitre_tactics": rule.mitre_tactics,
            "mitre_techniques": rule.mitre_techniques,
            "tags": rule.tags,
        })

    return alerts


if __name__ == "__main__":
    from storage.sqlite_backend import init_db, upsert_rule, list_rules

    db = init_db()
    print("[Sentinel] Loading built-in rules...")
    for rule in BUILTIN_RULES:
        upsert_rule(rule, db)
        print(f"  + {rule.id}: {rule.name}")

    rules = [DetectionRule(**r) for r in list_rules(db)]
    print(f"\nTotal rules: {len(rules)}")

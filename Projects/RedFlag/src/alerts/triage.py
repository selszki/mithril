#!/usr/bin/env python3
"""
RedFlag Alert Triage — Severity Scoring + MITRE ATT&CK Mapping
Applies standardized severity to alerts and maps findings to MITRE ATT&CK tactics.
"""
from datetime import datetime, timezone
from enum import Enum
from typing import Optional
from dataclasses import dataclass, field

from models import AlertType, AlertSeverity, MITRETactic, ExposureLevel, ThreatLevel


# ── MITRE ATT&CK Technique Mapping ──────────────────────────────────────────
ATTACK_MAPPING: dict[AlertType, list[str]] = {
    AlertType.BREACH_FOUND: [
        "T1580",  # Cloud Infrastructure Discovery
        "T1460",  # Non-Standard Port Use (varies)
    ],
    AlertType.DARKWEB_HIT: [
        "T1580",  # Cloud Infrastructure Discovery
        "T1651",  # Dark Web Monitoring
    ],
    AlertType.HIBP_EXPOSURE: [
        "T1580",  # Resource Development / Cloud Discovery
        "T1460",  # Non-Standard Port Use
    ],
    AlertType.PHISHING_DETECTED: [
        "T1566",  # Phishing
        "T1566.001",  # Spearphishing Attachment
        "T1566.002",  # Spearphishing Link
        "T1566.003",  # Spearphishing via Service
    ],
    AlertType.SPEAR_PHISHING: [
        "T1566",  # Phishing
        "T1566.001",  # Spearphishing Attachment
        "T1566.002",  # Spearphishing Link
        "T1598",  # Phishing for Information
        "T1598.003",  # Spearphishing via Service
    ],
    AlertType.LOOKALIKE_DOMAIN: [
        "T1605",  # Exploit Public-Facing Application
        "T1566.002",  # Spearphishing Link
        "T1605.002",  # Domain Trust
    ],
    AlertType.DNS_CHANGE: [
        "T1485",  # Data Destroyed (DNS hijacking)
        "T1498",  # Network Denial of Service
        "T1590",  # Gather Subdomain Information
    ],
    AlertType.NEW_SUBDOMAIN: [
        "T1590",  # Gather Subdomain Information
        "T1590.003",  # DNS Server Configuration
    ],
    AlertType.TLS_EXPIRING: [
        "T1501",  # Modify System Image
        "T1556",  # Modify Authentication Process
    ],
    AlertType.PORT_EXPOSED: [
        "T1580",  # Cloud Infrastructure Discovery
        "T1484",  # Exploitation for Privilege Escalation
        "T1018",  # Remote System Discovery
    ],
    AlertType.SCORE_THRESHOLD: [
        "T1046",  # Network Service Scanning
        "T1580",  # Cloud Infrastructure Discovery
    ],
}


# ── Tactic Metadata ──────────────────────────────────────────────────────────
TACTIC_DESCRIPTIONS: dict[str, str] = {
    "reconnaissance": "Gathering victim information (domains, emails, infrastructure)",
    "resource_development": "Acquiring resources needed for operations (infrastructure, tooling)",
    "initial_access": "Finding a way into the target environment",
    "credential_access": "Obtaining and using credentials",
    "discovery": "Exploring the environment to identify points of interest",
    "collection": "Gathering data of interest",
    "exfiltration": "Moving data out of the environment",
    "impact": "Manipulating, interrupting, or destroying systems or data",
}


# ── Severity Scoring ─────────────────────────────────────────────────────────
@dataclass
class SeverityThresholds:
    critical: int = 70
    high: int = 45
    medium: int = 20
    low: int = 0


@dataclass
class TriageResult:
    severity: AlertSeverity
    mitre_tactics: list[str]
    mitre_techniques: list[str]
    risk_factors: list[str]
    summary: str
    recommended_action: str
    threat_score: int = 0


def score_to_severity(score: int) -> AlertSeverity:
    if score >= 70:
        return AlertSeverity.CRITICAL
    if score >= 45:
        return AlertSeverity.HIGH
    if score >= 20:
        return AlertSeverity.MEDIUM
    return AlertSeverity.LOW


def triage_breach(breach_count: int, data_types: list[str]) -> TriageResult:
    """Triage a breach alert based on breach count and data types exposed."""
    risk_factors = []
    score = 0

    # Data type risk weights
    sensitive_types = {"ssn", "date of birth", "government_id", "passport", "driver_license"}
    high_value_types = {"password", "credit_card", "bank_account", "social_security_number"}
    medium_types = {"phone", "address", "name", "email", "ip_address"}

    for dt in data_types:
        dt_lower = dt.lower()
        if dt_lower in sensitive_types:
            score += 35
            risk_factors.append(f"Sensitive data exposed: {dt}")
        elif dt_lower in high_value_types:
            score += 25
            risk_factors.append(f"High-value credential exposed: {dt}")
        elif dt_lower in medium_types:
            score += 10
            risk_factors.append(f"Personal data exposed: {dt}")

    # Breach count factor
    if breach_count > 5:
        score += 20
        risk_factors.append(f"Multiple breaches ({breach_count})")
    elif breach_count > 1:
        score += 10
        risk_factors.append(f"{breach_count} breaches")

    score = min(100, score)
    severity = score_to_severity(score)

    # MITRE mapping
    techniques = ["T1580"]
    if any(dt.lower() in high_value_types for dt in data_types):
        techniques.append("T1552")  # Unsecured Credentials
    tactics = ["credential_access", "collection"]

    action = "Immediately rotate exposed credentials. Enable MFA on all accounts using this email."
    if any(dt.lower() in sensitive_types for dt in data_types):
        action += " Consider credit monitoring and identity theft protection."

    return TriageResult(
        severity=severity,
        mitre_tactics=tactics,
        mitre_techniques=techniques,
        risk_factors=risk_factors,
        summary=f"Exposed in {breach_count} breach(es) with {len(data_types)} data types",
        recommended_action=action,
    )


def triage_darkweb_hit(hit_count: int, critical_count: int, high_count: int) -> TriageResult:
    """Triage a dark web monitoring hit."""
    score = 0
    risk_factors = []

    score += critical_count * 20
    if critical_count > 0:
        risk_factors.append(f"{critical_count} CRITICAL dark web hits (passwords/SSN exposed)")

    score += high_count * 12
    if high_count > 0:
        risk_factors.append(f"{high_count} HIGH severity dark web hits")

    score += min(hit_count * 2, 20)
    if hit_count > 3:
        risk_factors.append(f"Multiple dark web appearances ({hit_count} total)")

    score = min(100, score)
    severity = score_to_severity(score)

    techniques = ATTACK_MAPPING.get(AlertType.DARKWEB_HIT, ["T1651"])
    tactics = ["resource_development", "reconnaissance"]
    action = "Rotate all exposed credentials immediately. Run FULL breach scan. Monitor for phishing attempts."
    if critical_count > 0:
        action += " Your passwords or highly sensitive data has appeared on dark web forums — treat as critical."

    return TriageResult(
        severity=severity,
        mitre_tactics=tactics,
        mitre_techniques=techniques,
        risk_factors=risk_factors,
        summary=f"Dark web hit: {hit_count} total, {critical_count} critical, {high_count} high",
        recommended_action=action,
    )


def triage_phishing(phishing_score: int, verdict: str, indicators: list[dict]) -> TriageResult:
    """Triage a phishing detection alert."""
    risk_factors = []
    score = phishing_score
    techniques = []

    # Add technique based on specific indicators found
    indicator_types = {ind.get("type") for ind in indicators}
    if "lookalike_domain" in indicator_types:
        techniques.append("T1566.002")  # Spearphishing Link
        risk_factors.append("Lookalike domain impersonating a known brand")
    if "credential_harvesting" in indicator_types:
        techniques.append("T1552")  # Unsecured Credentials
        risk_factors.append("Credential harvesting form detected")
    if "dangerous_attachment" in indicator_types:
        techniques.append("T1566.001")  # Spearphishing Attachment
        risk_factors.append("Dangerous attachment detected")
    if "reply_to_mismatch" in indicator_types:
        techniques.append("T1598")  # Phishing for Information
        risk_factors.append("Reply-To address mismatch")

    severity = score_to_severity(score)
    tactics = ["initial_access", "phishing" in verdict.lower() and "reconnaissance" or "initial_access"]

    action_map = {
        "CONFIRMED_PHISHING": "Do NOT click any links. Report to your security team. Delete the email immediately.",
        "LIKELY_PHISHING": "Treat as malicious. Verify sender through official channels before any action.",
        "SUSPICIOUS": "Verify the sender independently. Do not click links until confirmed legitimate.",
        "CLEAN": "No immediate action required.",
    }
    action = action_map.get(verdict, "Review indicators and take appropriate action.")

    return TriageResult(
        severity=severity,
        mitre_tactics=["initial_access"],
        mitre_techniques=techniques or ["T1566"],
        risk_factors=risk_factors,
        summary=f"Phishing analysis score {phishing_score}/100 — verdict: {verdict}",
        recommended_action=action,
    )


def triage_hibp_exposure(breach_count: int, breach_names: list[str]) -> TriageResult:
    """Triage HIBP-specific exposure."""
    score = min(100, breach_count * 15)
    severity = score_to_severity(score)
    risk_factors = [f"Appears in HIBP breach: {name}" for name in breach_names[:5]]

    techniques = ["T1580"]
    if any("password" in n.lower() for n in breach_names):
        techniques.append("T1552.001")
        risk_factors.append("Password data may be included in breach")

    return TriageResult(
        severity=severity,
        mitre_tactics=["credential_access"],
        mitre_techniques=techniques,
        risk_factors=risk_factors,
        summary=f"Appears in {breach_count} HIBP breach(s)",
        recommended_action="Check if password was reused anywhere. Enable MFA. Rotate exposed passwords.",
    )


def triage_tls_expiring(days_to_expiry: int) -> TriageResult:
    """Triage a TLS certificate expiring soon."""
    score = 0
    risk_factors = []

    if days_to_expiry <= 0:
        score = 90
        risk_factors.append("TLS certificate ALREADY EXPIRED — HTTPS is broken")
    elif days_to_expiry <= 7:
        score = 70
        risk_factors.append(f"TLS certificate expires in {days_to_expiry} days — urgent renewal needed")
    elif days_to_expiry <= 30:
        score = 40
        risk_factors.append(f"TLS certificate expires in {days_to_expiry} days")
    else:
        score = 10

    severity = score_to_severity(score)
    return TriageResult(
        severity=severity,
        mitre_tactics=["impact"],
        mitre_techniques=["T1501"],  # Modify System Image (availability impact)
        risk_factors=risk_factors,
        summary=f"TLS certificate {'expired' if days_to_expiry <= 0 else f'expires in {days_to_expiry} days'}",
        recommended_action="Renew TLS certificate immediately if expired or within 14 days.",
    )


def triage_port_exposed(open_ports: list[dict]) -> TriageResult:
    """Triage exposed ports."""
    risk_factors = []
    score = 0
    critical_ports = {21, 23, 1433, 3306, 5432, 6379, 27017, 11211, 9200}
    high_ports = {8080, 8443, 445, 139}

    exposed = []
    for p in open_ports:
        port = p.get("port", 0)
        if port in critical_ports:
            score += 30
            risk_factors.append(f"CRITICAL port {port} ({p.get('service', '')}) exposed to internet")
            exposed.append(port)
        elif port in high_ports:
            score += 15
            risk_factors.append(f"High-risk port {port} ({p.get('service', '')}) exposed")
            exposed.append(port)

    score = min(100, score)
    severity = score_to_severity(score)

    return TriageResult(
        severity=severity,
        mitre_tactics=["discovery", "initial_access"],
        mitre_techniques=["T1018", "T1580"],
        risk_factors=risk_factors,
        summary=f"{len(exposed)} critical/high-risk ports exposed to internet",
        recommended_action="Close or firewall off exposed ports. Database services should NEVER be internet-facing.",
    )


def triage_dns_change(old_records: dict, new_records: dict) -> TriageResult:
    """Triage a DNS record change."""
    risk_factors = []
    score = 30

    if old_records and new_records:
        removed = set(old_records.get("A", [])) - set(new_records.get("A", []))
        added = set(new_records.get("A", [])) - set(old_records.get("A", []))
        if added:
            risk_factors.append(f"New A record(s) added: {added}")
            score += 30
        if removed:
            risk_factors.append(f"A record(s) removed: {removed}")
            score += 15

    score = min(100, score)
    severity = score_to_severity(score)

    return TriageResult(
        severity=severity,
        mitre_tactics=["impact"],
        mitre_techniques=["T1485", "T1590"],
        risk_factors=risk_factors,
        summary="DNS record change detected — review for DNS hijacking",
        recommended_action="Verify this change was intentional. DNS hijacking redirects traffic to attacker-controlled servers.",
    )


def get_mitre_tactics(alert_type: AlertType) -> list[MITRETactic]:
    """Map alert type to MITRE ATT&CK tactics."""
    MAP = {
        AlertType.BREACH_FOUND: [MITRETactic.INITIAL_ACCESS, MITRETactic.EXFILTRATION],
        AlertType.DARKWEB_HIT: [MITRETactic.EXFILTRATION, MITRETactic.COLLECTION],
        AlertType.SPEAR_PHISHING: [MITRETactic.INITIAL_ACCESS, MITRETactic.DISCOVERY],
        AlertType.PHISHING_DETECTED: [MITRETactic.INITIAL_ACCESS],
        AlertType.LOOKALIKE_DOMAIN: [MITRETactic.INITIAL_ACCESS],
        AlertType.PORT_EXPOSED: [MITRETactic.EXFILTRATION, MITRETactic.CREDENTIAL_ACCESS],
        AlertType.TLS_EXPIRING: [MITRETactic.INITIAL_ACCESS],
        AlertType.NEW_SUBDOMAIN: [MITRETactic.RECON],
        AlertType.DNS_CHANGE: [MITRETactic.INITIAL_ACCESS],
        AlertType.HIBP_EXPOSURE: [MITRETactic.EXFILTRATION],
    }
    return MAP.get(alert_type, [MITRETactic.RECON])


def get_severity_for_count(alert_type: AlertType, count: int) -> AlertSeverity:
    """Get severity based on alert type and occurrence count."""
    thresholds = {
        AlertType.BREACH_FOUND: (1, 3, 10),
        AlertType.DARKWEB_HIT: (1, 5, 15),
        AlertType.PORT_EXPOSED: (1, 1, 3),
    }
    low, high, critical = thresholds.get(alert_type, (3, 10, 20))
    if count >= critical:
        return AlertSeverity.CRITICAL
    elif count >= high:
        return AlertSeverity.HIGH
    elif count >= low:
        return AlertSeverity.MEDIUM
    return AlertSeverity.LOW


def triage_score_threshold(score: int, threshold: int = 50) -> TriageResult:
    """Generic threshold-based triage."""
    if score >= threshold + 30:
        severity = AlertSeverity.CRITICAL
    elif score >= threshold + 10:
        severity = AlertSeverity.HIGH
    elif score >= threshold:
        severity = AlertSeverity.MEDIUM
    else:
        severity = AlertSeverity.LOW

    return TriageResult(
        severity=severity,
        threat_score=score,
        mitre_tactics=["discovery"],
        mitre_techniques=["T1046"],
        risk_factors=[f"Score {score} exceeds threshold {threshold}"],
        summary=f"Generic threshold alert: score={score}",
        recommended_action="Investigate source of elevated score.",
    )


# ── Unified Triage Dispatcher ────────────────────────────────────────────────
def triage_alert(alert_type: AlertType, **context) -> TriageResult:
    """
    Route any alert to the appropriate triage function.

    When severity=AlertSeverity is passed explicitly in context, it overrides the
    computed triage severity. This preserves escalation logic from the alerter
    when alerts are routed through triage for MITRE mapping.
    """
    dispatch: dict[AlertType, callable] = {
        AlertType.BREACH_FOUND: lambda: triage_breach(
            context.get("breach_count", 0), context.get("data_types", [])
        ),
        AlertType.DARKWEB_HIT: lambda: triage_darkweb_hit(
            context.get("hit_count", 0), context.get("critical_count", 0), context.get("high_count", 0)
        ),
        AlertType.PHISHING_DETECTED: lambda: triage_phishing(
            context.get("phishing_score", 0), context.get("verdict", ""), context.get("indicators", [])
        ),
        AlertType.SPEAR_PHISHING: lambda: triage_phishing(
            context.get("phishing_score", 0), context.get("verdict", ""), context.get("indicators", [])
        ),
        AlertType.LOOKALIKE_DOMAIN: lambda: triage_phishing(
            context.get("phishing_score", 0), context.get("verdict", ""), context.get("indicators", [])
        ),
        AlertType.HIBP_EXPOSURE: lambda: triage_hibp_exposure(
            context.get("breach_count", 0), context.get("breach_names", [])
        ),
        AlertType.TLS_EXPIRING: lambda: triage_tls_expiring(context.get("days_to_expiry", 999)),
        AlertType.PORT_EXPOSED: lambda: triage_port_exposed(context.get("open_ports", [])),
        AlertType.DNS_CHANGE: lambda: triage_dns_change(
            context.get("old_records", {}), context.get("new_records", {})
        ),
        AlertType.SCORE_THRESHOLD: lambda: triage_score_threshold(
            context.get("score", 0), context.get("threshold", 50)
        ),
        AlertType.NEW_SUBDOMAIN: lambda: TriageResult(
            severity=AlertSeverity.LOW,
            mitre_tactics=["reconnaissance"],
            mitre_techniques=["T1590"],
            risk_factors=["New subdomain discovered"],
            summary="New subdomain found",
            recommended_action="Verify this subdomain is expected. Unexpected subdomains may indicate shadow IT.",
        ),
        AlertType.AGENT_DORMANT: lambda: TriageResult(
            severity=AlertSeverity.MEDIUM,
            mitre_tactics=["reconnaissance"],
            mitre_techniques=["T1592"],
            risk_factors=["Agent has stopped sending heartbeats"],
            summary="Coding agent has gone dormant",
            recommended_action="Check agent status. Restart or deregister if permanently offline.",
        ),
    }

    explicit_severity = context.get("severity")

    triage_fn = dispatch.get(alert_type)
    if triage_fn:
        result = triage_fn()
        # Apply explicit severity from alerter escalation when provided,
        # ensuring critical/high alerts from the alerter don't get demoted.
        if explicit_severity is not None and explicit_severity != result.severity:
            result.severity = explicit_severity
        return result

    return TriageResult(
        severity=explicit_severity or AlertSeverity.MEDIUM,
        mitre_tactics=["reconnaissance"],
        mitre_techniques=[],
        risk_factors=["Unknown alert type"],
        summary=f"Alert type {alert_type.value} received",
        recommended_action="Review manually.",
    )


if __name__ == "__main__":
    print("=== Triage Tests ===")

    r = triage_breach(3, ["password", "email", "phone"])
    print(f"Breach (3 breaches, password+email+phone): {r.severity.value} — {r.summary}")
    print(f"  MITRE: {r.mitre_tactics} / {r.mitre_techniques}")
    print(f"  Action: {r.recommended_action}")

    r = triage_darkweb_hit(5, critical_count=1, high_count=2)
    print(f"\nDark web (5 hits, 1 critical): {r.severity.value} — {r.summary}")
    print(f"  MITRE: {r.mitre_tactics} / {r.mitre_techniques}")

    r = triage_phishing(80, "CONFIRMED_PHISHING", [{"type": "lookalike_domain"}])
    print(f"\nPhishing (score 80): {r.severity.value} — {r.summary}")

    r = triage_tls_expiring(5)
    print(f"\nTLS expiring (5 days): {r.severity.value} — {r.summary}")

    r = triage_port_exposed([{"port": 3306, "service": "MySQL"}, {"port": 22, "service": "SSH"}])
    print(f"\nPort exposed (MySQL+SSH): {r.severity.value} — {r.summary}")

"""
Unified Correlation Engine — MITHRIL Intelligence Layer
Correlates signals across Sentinel SIEM events, RedFlag breach/DNS monitoring,
and CVE data to surface cross-product threats.
"""
import os, json, sqlite3, logging
from datetime import datetime, timezone, timedelta
from typing import Optional, Generator
from collections import defaultdict

logger = logging.getLogger("sentinel.correlation")

SENTINEL_DB = os.environ.get("SENTINEL_DB", "/tmp/sentinel.db")
REDFLAG_DB = os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db")


# ── Correlation Result ─────────────────────────────────────────────────────

class CorrelatedThreat:
    """
    A threat that has been correlated across multiple products/sources.
    Represents a higher-confidence, higher-priority alert.
    """

    def __init__(self, correlation_id: str, title: str, severity: str):
        self.correlation_id = correlation_id
        self.title = title
        self.severity = severity
        self.threat_score = 0
        self.indicators: list[dict] = []
        self.mitre_tactics: list[str] = []
        self.mitre_techniques: list[str] = []
        self.alert_ids: list[str] = []
        self.sources: list[str] = []
        self.first_seen: Optional[datetime] = None
        self.last_seen: Optional[datetime] = None
        self.event_count = 0
        self.description = ""
        self.recommended_action = ""

    def add_indicator(self, indicator: str, indicator_type: str, source: str,
                      score: int = 0, alert_id: str = ""):
        self.indicators.append({
            "indicator": indicator,
            "type": indicator_type,
            "source": source,
            "score": score,
            "alert_id": alert_id,
        })
        self.alert_ids.append(alert_id)
        self.sources.append(source)
        self.event_count += 1
        self.threat_score = min(100, self.threat_score + score)

    def finalize(self) -> "CorrelatedThreat":
        self.alert_ids = list(set(self.alert_ids))
        self.sources = list(set(self.sources))
        if self.first_seen is None:
            self.first_seen = datetime.now(timezone.utc)
        if self.last_seen is None:
            self.last_seen = datetime.now(timezone.utc)
        return self

    def to_dict(self) -> dict:
        return {
            "correlation_id": self.correlation_id,
            "title": self.title,
            "severity": self.severity,
            "threat_score": self.threat_score,
            "indicators": self.indicators,
            "mitre_tactics": self.mitre_tactics,
            "mitre_techniques": self.mitre_techniques,
            "alert_ids": self.alert_ids,
            "sources": self.sources,
            "first_seen": self.first_seen.isoformat() if self.first_seen else None,
            "last_seen": self.last_seen.isoformat() if self.last_seen else None,
            "event_count": self.event_count,
            "description": self.description,
            "recommended_action": self.recommended_action,
        }


# ── Indicator Extractors ───────────────────────────────────────────────────

def extract_indicators_from_sentinel_events(
    conn: sqlite3.Connection,
    hours: int = 24,
) -> dict[str, list[dict]]:
    """
    Extract unique indicators (IPs, emails, domains) from Sentinel events.
    Returns {indicator_type: [{indicator, source, severity, event_type, time}]}
    """
    cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
    cur = conn.cursor()
    cur.execute("""
        SELECT uid, time, event_type, severity, source,
               actor_json, src_endpoint_json, raw_tags_json
        FROM events
        WHERE time >= ?
        ORDER BY time DESC
    """, (cutoff,))
    rows = cur.fetchall()

    by_type: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        uid, time, event_type, severity, source = row[0], row[1], row[2], row[3], row[4]
        actor_json = row[5] or "{}"
        try:
            actor = json.loads(actor_json)
        except (json.JSONDecodeError, TypeError):
            actor = {}

        # IP indicator
        ip = actor.get("ip", "")
        if ip and _is_valid_ip(ip):
            by_type["ip"].append({
                "indicator": ip,
                "source": source,
                "severity": severity,
                "event_type": event_type,
                "time": time,
                "alert_id": f"sentinel:{uid}",
            })

        # Email indicator
        email = actor.get("email", "")
        if email and "@" in email:
            by_type["email"].append({
                "indicator": email,
                "source": source,
                "severity": severity,
                "event_type": event_type,
                "time": time,
                "alert_id": f"sentinel:{uid}",
            })

    return by_type


def extract_indicators_from_redflag(
    db_path: str,
    hours: int = 24,
) -> dict[str, list[dict]]:
    """Extract indicators from RedFlag alerts."""
    try:
        conn = sqlite3.connect(db_path, timeout=5)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cutoff = (datetime.now(timezone.utc) - timedelta(hours=hours)).isoformat()
        cur.execute("""
            SELECT a.id, a.alert_type, a.severity, a.created_at,
                   a.message, a.findings, m.email, m.domain
            FROM alerts a
            JOIN monitored_entries m ON m.id = a.entry_id
            WHERE a.created_at >= ? AND a.resolved = 0
        """, (cutoff,))
        rows = cur.fetchall()
        conn.close()
    except sqlite3.OperationalError:
        return defaultdict(list)

    by_type: dict[str, list[dict]] = defaultdict(list)
    for row in rows:
        alert_id = row["id"]
        alert_type = row["alert_type"]
        severity = row["severity"]
        email = row["email"]
        domain = row["domain"]
        message = row["message"]

        if email:
            score = _severity_to_score(severity)
            by_type["email"].append({
                "indicator": email,
                "source": "redflag",
                "severity": severity,
                "event_type": alert_type,
                "time": row["created_at"],
                "alert_id": f"redflag:{alert_id}",
            })

            # Domain correlation
            if domain:
                by_type["domain"].append({
                    "indicator": domain,
                    "source": "redflag",
                    "severity": severity,
                    "event_type": alert_type,
                    "time": row["created_at"],
                    "alert_id": f"redflag:{alert_id}",
                })

    return by_type


# ── Correlation Rules ──────────────────────────────────────────────────────

RULES = [
    {
        "id": "cred_leak_crossref",
        "name": "Credential Leak Cross-Reference",
        "description": "Email appears in breach AND dark web → critical credential exposure",
        "min_indicators": 2,
        "indicator_types": ["email"],
        "sources": ["redflag"],
        "event_type_match": ["breach_found", "hibp_exposure", "darkweb_hit"],
        "severity": "critical",
        "score": 40,
        "mitre_tactics": ["credential_access"],
        "mitre_techniques": ["T1580", "T1552"],
        "recommended_action": "IMMEDIATE credential rotation. Same email exposed across multiple sources = high confidence breach. Enable MFA everywhere.",
    },
    {
        "id": "phishing_dns_tls_chain",
        "name": "Phishing + DNS + TLS Chain",
        "description": "Phishing detected AND suspicious DNS changes AND TLS issues on same domain",
        "min_indicators": 2,
        "indicator_types": ["domain"],
        "sources": ["redflag"],
        "event_type_match": ["phishing_detected", "dns_change", "tls_expiring", "lookalike_domain"],
        "severity": "high",
        "score": 35,
        "mitre_tactics": ["initial_access", "phishing"],
        "mitre_techniques": ["T1566", "T1605"],
        "recommended_action": "Domain under active attack. Block domain at DNS level. Issue new TLS cert. Warn users of phishing campaign.",
    },
    {
        "id": "port_exposed_with_auth",
        "name": "Exposed Port with Authentication Events",
        "description": "Sensitive port exposed AND authentication events from same IP",
        "min_indicators": 2,
        "indicator_types": ["ip"],
        "sources": ["sentinel", "redflag"],
        "event_type_match": ["port_exposed", "network_connection", "authentication"],
        "severity": "critical",
        "score": 50,
        "mitre_tactics": ["initial_access", "discovery"],
        "mitre_techniques": ["T1018", "T1484"],
        "recommended_action": "CRITICAL: Exposed port AND auth activity detected. Immediately firewall port. Investigate auth logs for compromise.",
    },
    {
        "id": "cve_breach_enrichment",
        "name": "CVE + Breach Enrichment",
        "description": "CVE with known exploit + email/domain exposed in breach",
        "min_indicators": 2,
        "indicator_types": ["email", "domain"],
        "sources": ["sentinel", "codehunter"],
        "event_type_match": ["vulnerability", "breach_found", "exposure"],
        "severity": "critical",
        "score": 45,
        "mitre_tactics": ["impact"],
        "mitre_techniques": ["T1580"],
        "recommended_action": "Known-exploitable CVE affecting user with breach exposure. Prioritize patching. Assume compromise.",
    },
    {
        "id": "anomaly_burst_corr",
        "name": "Anomaly Burst Correlation",
        "description": "Multiple anomalous events from same source in short window",
        "min_indicators": 3,
        "indicator_types": ["ip"],
        "sources": ["sentinel"],
        "event_type_match": ["port_scan", "http_403_threshold", "failed_auth"],
        "severity": "high",
        "score": 30,
        "mitre_tactics": ["discovery", "reconnaissance"],
        "mitre_techniques": ["T1046", "T1595"],
        "recommended_action": "Reconnaissance pattern detected from single source. Block IP at firewall. Review access logs for successful compromise.",
    },
]


# ── Core Correlation ───────────────────────────────────────────────────────

def correlate_threats(
    sentinel_db: str = SENTINEL_DB,
    redflag_db: str = REDFLAG_DB,
    window_hours: int = 24,
) -> list[dict]:
    """
    Main entry point: correlate recent signals across products.
    Returns list of correlated threat dicts.
    """
    results: list[dict] = []
    correlated: list[CorrelatedThreat] = []

    # Pull indicators from both products
    try:
        s_conn = sqlite3.connect(sentinel_db, timeout=10)
        s_conn.row_factory = sqlite3.Row
    except sqlite3.Error:
        logger.warning("[Correlation] Sentinel DB not accessible")
        return results

    sentinel_indicators = extract_indicators_from_sentinel_events(s_conn, window_hours)
    redflag_indicators = extract_indicators_from_redflag(redflag_db, window_hours)
    s_conn.close()

    # Merge indicators by type
    all_by_type: dict[str, list[dict]] = defaultdict(list)
    for itype, inds in sentinel_indicators.items():
        all_by_type[itype].extend(inds)
    for itype, inds in redflag_indicators.items():
        all_by_type[itype].extend(inds)

    # Apply correlation rules
    for rule in RULES:
        if not rule.get("enabled", True):
            continue
        hits = _apply_rule(rule, all_by_type)
        correlated.extend(hits)

    # Deduplicate correlated threats by indicator overlap
    deduped = _deduplicate_correlations(correlated)

    return [t.to_dict() for t in deduped]


def _apply_rule(rule: dict, all_indicators: dict[str, list[dict]]) -> list[CorrelatedThreat]:
    """Apply a single correlation rule across indicators."""
    results: list[CorrelatedThreat] = []
    min_indicators = rule.get("min_indicators", 2)
    indicator_types = rule.get("indicator_types", [])
    event_type_match = rule.get("event_type_match", [])
    sources = set(rule.get("sources", []))
    severity = rule.get("severity", "high")
    score = rule.get("score", 25)

    for itype in indicator_types:
        indicators = all_indicators.get(itype, [])
        if not indicators:
            continue

        # Group by indicator value
        by_value: dict[str, list[dict]] = defaultdict(list)
        for ind in indicators:
            # Filter by source if specified
            if sources and ind["source"] not in sources:
                continue
            # Filter by event type if specified
            if event_type_match and ind["event_type"] not in event_type_match:
                continue
            by_value[ind["indicator"]].append(ind)

        for indicator_value, matches in by_value.items():
            if len(matches) < min_indicators:
                continue

            threat = CorrelatedThreat(
                correlation_id=f"corr:{rule['id']}:{indicator_value[:32]}",
                title=f"{rule['name']}: {indicator_value}",
                severity=severity,
            )

            total_score = 0
            for m in matches:
                threat.add_indicator(
                    indicator=m["indicator"],
                    indicator_type=itype,
                    source=m["source"],
                    score=score,
                    alert_id=m["alert_id"],
                )
                total_score += _severity_to_score(m["severity"])

            threat.threat_score = min(100, (total_score + score * len(matches)) // 2)
            threat.mitre_tactics = rule.get("mitre_tactics", [])
            threat.mitre_techniques = rule.get("mitre_techniques", [])
            threat.description = rule["description"]
            threat.recommended_action = rule.get("recommended_action", "")
            threat.finalize()
            results.append(threat)

    return results


def _deduplicate_correlations(threats: list[CorrelatedThreat]) -> list[CorrelatedThreat]:
    """Remove duplicate/correlated threats that share the same indicators."""
    if not threats:
        return []
    threats.sort(key=lambda t: t.threat_score, reverse=True)
    seen_indicators: set[str] = set()
    deduped: list[CorrelatedThreat] = []
    for t in threats:
        t_indicators = {i["indicator"] for i in t.indicators}
        if t_indicators and not t_indicators.intersection(seen_indicators):
            deduped.append(t)
            seen_indicators.update(t_indicators)
    return deduped


# ── Helpers ────────────────────────────────────────────────────────────────

def _is_valid_ip(ip: str) -> bool:
    parts = ip.split(".")
    if len(parts) != 4:
        return False
    return all(p.isdigit() and 0 <= int(p) <= 255 for p in parts)


def _severity_to_score(severity: str) -> int:
    return {"critical": 40, "high": 25, "medium": 15, "low": 5, "unknown": 0}.get(
        severity.lower(), 10
    )


# ── CLI ─────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import sys
    logging.basicConfig(level=logging.INFO)

    window = int(sys.argv[1]) if len(sys.argv) > 1 else 24
    print(f"[Correlation] Correlating threats over last {window}h...")
    threats = correlate_threats(window_hours=window)
    print(f"[Correlation] Found {len(threats)} correlated threats:")
    for t in threats:
        print(f"  [{t['severity'].upper()}] {t['title']} (score={t['threat_score']}, "
              f"indicators={len(t['indicators'])}, sources={t['sources']})")
        if t.get("recommended_action"):
            print(f"    → {t['recommended_action'][:100]}")
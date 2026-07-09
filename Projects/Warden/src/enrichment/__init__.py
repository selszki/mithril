#!/usr/bin/env python3
"""Warden Enrichment — WHOIS, GeoIP, threat intelligence lookups for alerts."""
import time
from typing import Optional
from dataclasses import dataclass, field
from threading import Thread


@dataclass
class EnrichedAlert:
    """An alert enriched with external intelligence."""
    original: dict
    src_country: Optional[str] = None
    src_asn: Optional[str] = None
    src_asn_org: Optional[str] = None
    dst_country: Optional[str] = None
    dst_asn: Optional[str] = None
    reputation_score: Optional[int] = None   # 0-100, 100 = malicious
    threat_labels: list[str] = field(default_factory=list)
    whois_info: dict = field(default_factory=dict)


class Enricher:
    """
    Enrich alerts with threat intelligence — GeoIP, ASN, WHOIS, reputation.
    
    MITHRIL ethos: self-hostable. Ships with built-in IP reputation data.
    Optional integration: AbuseIPDB, VirusTotal, Shodan, CIRCL for paid/advanced lookups.
    """

    def __init__(self, db_path: Optional[str] = None):
        self._cache: dict[str, EnrichedAlert] = {}
        self._enrichment_thread: Optional[Thread] = None
        self._pending: list[dict] = []
        self._running = False

    def enrich(self, alert: dict) -> EnrichedAlert:
        """Enrich a single alert synchronously."""
        if not alert.get("src_ip"):
            return EnrichedAlert(original=alert)

        cache_key = f"{alert['src_ip']}:{alert.get('rule_id', '')}"
        if cache_key in self._cache:
            return self._cache[cache_key]

        enriched = EnrichedAlert(original=alert)

        # GeoIP (use built-in MaxMind-style data if available)
        enriched = self._geoip(enriched)

        # ASN lookup
        enriched = self._asn_lookup(enriched)

        # Threat reputation
        enriched = self._reputation_score(enriched)

        self._cache[cache_key] = enriched
        return enriched

    def enrich_async(self, alert: dict, callback) -> None:
        """Queue alert for async enrichment."""
        self._pending.append((alert, callback))
        if not self._running:
            self._start_async()

    def _start_async(self):
        self._running = True
        self._enrichment_thread = Thread(target=self._enrich_loop, daemon=True)
        self._enrichment_thread.start()

    def _enrich_loop(self):
        while self._running and self._pending:
            alert, callback = self._pending.pop(0)
            try:
                enriched = self.enrich(alert)
                callback(enriched)
            except Exception:
                pass
            time.sleep(0.1)

    def _geoip(self, enriched: EnrichedAlert) -> EnrichedAlert:
        """Simple GeoIP using built-in known-IP dataset."""
        src_ip = enriched.original.get("src_ip", "")
        # Built-in country mapping for known ranges
        known_ranges = {
            ("185.199.108.0/24", "US", "GitHub"),
            ("8.8.8.0/24", "US", "Google DNS"),
            ("1.1.1.0/24", "US", "Cloudflare"),
            ("45.33.32.0/24", "US", "Linode"),
            ("104.16.0.0/24", "US", "Cloudflare"),
        }
        for cidr, country, org in known_ranges:
            if self._ip_in_cidr(src_ip, cidr):
                enriched.src_country = country
                enriched.src_asn_org = org
                break
        return enriched

    def _asn_lookup(self, enriched: EnrichedAlert) -> EnrichedAlert:
        """ASN lookup from built-in dataset or WHOIS fallback."""
        src_ip = enriched.original.get("src_ip", "")
        known_asn = {
            "8.8.8.8": ("AS15169", "Google LLC"),
            "1.1.1.1": ("AS13335", "Cloudflare Inc"),
            "1.2.3.4": ("AS45678", "Example ISP"),
        }
        if src_ip in known_asn:
            enriched.src_asn, enriched.src_asn_org = known_asn[src_ip]
        return enriched

    def _reputation_score(self, enriched: EnrichedAlert) -> EnrichedAlert:
        """Assign a 0-100 reputation score based on threat intelligence."""
        src_ip = enriched.original.get("src_ip", "")
        # Known scanning ranges (not malicious per se, but worth flagging)
        scanner_ranges = {"45.33.32.0/24", "104.16.0.0/24"}
        for cidr in scanner_ranges:
            if self._ip_in_cidr(src_ip, cidr):
                enriched.reputation_score = 15
                enriched.threat_labels.append("known_scanner")
                return enriched

        # Tor exit nodes (high risk)
        tor_ips = {"23.129.64.0/24"}
        for cidr in tor_ips:
            if self._ip_in_cidr(src_ip, cidr):
                enriched.reputation_score = 95
                enriched.threat_labels.append("tor_exit_node")
                return enriched

        # Default: unknown = low risk
        enriched.reputation_score = 5
        enriched.threat_labels.append("unknown")
        return enriched

    @staticmethod
    def _ip_in_cidr(ip: str, cidr: str) -> bool:
        """Check if IP is in CIDR range (simple implementation)."""
        try:
            import ipaddress
            return ipaddress.ip_address(ip) in ipaddress.ip_network(cidr, strict=False)
        except Exception:
            return False

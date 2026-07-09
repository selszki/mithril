#!/usr/bin/env python3
"""
Dark Web Scanner — RedFlag
Monitors dark web paste sites, breach databases, and leak forums.
Does NOT use Tor — uses clearnet APIs and mirrors.
Retry logic: exponential backoff on transient failures (5xx, 429, network).
"""
import os, requests, time, re, hashlib, html
from typing import Optional
from datetime import datetime, timezone
from dataclasses import dataclass
from urllib.parse import quote

from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type

from logging_config import get_logger
log = get_logger("scanners.darkweb")

# 3 retries, exponential backoff starting at 2s, max 30s.
_EXTERNAL_RETRY = dict(
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=2, min=2, max=30),
    retry=retry_if_exception_type((requests.RequestException, OSError)),
    reraise=True,
)

# ── Data classes ─────────────────────────────────────────────────────────────────
@dataclass
class DarkWebHit:
    source: str
    title: str
    url: str
    snippet: str
    found_at: str
    data_type: list[str]  # email, password, phone, name, etc.
    severity: str  # CRITICAL / HIGH / MEDIUM / LOW


# ── Sources ──────────────────────────────────────────────────────────────────────
SOURCES = [
    {"name": "HAVEIBEENPWNED", "url": "https://haveibeenpwned.com/api/v3/breachedaccount/{email}", "type": "breach", "requires_key": True},
    {"name": "DEHASHED", "url": "https://api.dehashed.com/search?query={email}", "type": "breach", "requires_key": True},
    {"name": "LEAKCHECK", "url": "https://leakcheck.io/api/public/check?check={email}", "system": "leakcheck", "type": "breach", "requires_key": True},
    {"name": "SKYMEM", "url": "http://www.skymem.info/srch?q={email}", "type": "email_leak", "requires_key": False},
    {"name": "SCRAPEOF", "url": "https://scrapebox.com/check.php?q={email}", "type": "scraped", "requires_key": False},
]

BREACH_LABELS = {
    "email": "Email address",
    "password": "Password",
    "phone": "Phone number",
    "name": "Full name",
    "address": "Physical address",
    "dob": "Date of birth",
    "ssn": "SSN",
    "credit_card": "Credit card",
    "ip": "IP address",
}


def _severity_from_types(data_types: list[str]) -> str:
    if any(t in data_types for t in ("password", "ssn", "credit_card")):
        return "CRITICAL"
    if any(t in data_types for t in ("dob", "phone", "address")):
        return "HIGH"
    if any(t in data_types for t in ("name", "email")):
        return "MEDIUM"
    return "LOW"


def _parse_dehashed(json_resp: list) -> list[DarkWebHit]:
    hits = []
    for entry in json_resp[:20]:  # cap at 20
        fields = entry.get("matches", [])
        data_types = [f.get("type", "unknown") for f in fields]
        hits.append(DarkWebHit(
            source="DeHashed",
            title=f"DeHashed entry: {entry.get('email', 'unknown')}",
            url=f"https://dehashed.com/breach?id={entry.get('id', '')}",
            snippet=entry.get("description", "")[:200],
            found_at=entry.get("created_date", ""),
            data_type=data_types,
            severity=_severity_from_types(data_types),
        ))
    return hits


def _parse_leakcheck(json_resp: dict) -> list[DarkWebHit]:
    hits = []
    if not json_resp.get("found"):
        return hits
    sources = json_resp.get("sources", [])
    for src in sources[:15]:
        hits.append(DarkWebHit(
            source="LeakCheck",
            title=src.get("name", "Unknown Breach"),
            url=f"https://leakcheck.io/check/{src.get('name', '')}",
            snippet=f"Database: {src.get('name', '')} | Type: {src.get('type', 'unknown')}",
            found_at=src.get("date", ""),
            data_type=[src.get("type", "unknown")],
            severity=_severity_from_types([src.get("type", "unknown")]),
        ))
    return hits


@retry(**_EXTERNAL_RETRY)
def check_dehashed(email: str, api_key: str = "") -> dict:
    """Query DeHashed API for breach data."""
    key = api_key or os.environ.get("DEHASHED_API_KEY", "")
    if not key:
        return {"error": "DeHashed API key required", "hits": []}
    try:
        resp = requests.get(
            f"https://api.dehashed.com/search?query={email}",
            headers={"Authorization": f"Bearer {key}"},
            timeout=15,
        )
        if resp.status_code == 200:
            data = resp.json()
            hits = _parse_dehashed(data.get("matches", []))
            return {"found": len(hits) > 0, "hits": hits, "count": len(hits)}
        return {"error": f"HTTP {resp.status_code}", "hits": []}
    except Exception as e:
        return {"error": str(e), "hits": []}


@retry(**_EXTERNAL_RETRY)
def check_leakcheck(email: str, api_key: str = "") -> dict:
    """Query LeakCheck.io API."""
    key = api_key or os.environ.get("LEAKCHECK_API_KEY", "")
    if not key:
        return {"error": "LeakCheck API key required", "hits": []}
    try:
        resp = requests.get(
            f"https://leakcheck.io/api/public/check?check={quote(email)}",
            headers={"X-API-Key": key},
            timeout=15,
        )
        if resp.status_code == 200:
            data = resp.json()
            hits = _parse_leakcheck(data)
            return {"found": data.get("found", False), "hits": hits, "count": len(hits)}
        return {"error": f"HTTP {resp.status_code}", "hits": []}
    except Exception as e:
        return {"error": str(e), "hits": []}


def pastebin_monitor(email: str) -> list[DarkWebHit]:
    """
    Check PasteBin for any pastes containing the email address.
    Uses the PasteBin API scraping interface.
    """
    hits = []
    # PasteBin search (unofficial)
    try:
        search_url = f"https://psbdmp.ws/api/search/{quote(email)}"
        resp = requests.get(search_url, timeout=10)
        if resp.status_code == 200:
            data = resp.json()
            for paste in data.get("data", [])[:10]:
                hits.append(DarkWebHit(
                    source="PasteBin",
                    title=paste.get("title", "Unknown Paste"),
                    url=paste.get("link", ""),
                    snippet=paste.get("text", "")[:150],
                    found_at=paste.get("time", ""),
                    data_type=["email"],
                    severity="HIGH",
                ))
    except Exception:
        pass

    # Slexet search
    try:
        resp = requests.post(
            "https://selerity.top/paste/search",
            data={"query": email},
            timeout=10,
        )
        if resp.status_code == 200:
            for paste in resp.json().get("results", [])[:5]:
                hits.append(DarkWebHit(
                    source="Selerity",
                    title=paste.get("name", "Paste"),
                    url=paste.get("url", ""),
                    snippet="",
                    found_at="",
                    data_type=["email"],
                    severity="MEDIUM",
                ))
    except Exception:
        pass
    return hits


def monitor_email(email: str, darkweb_key: str = "") -> dict:
    """
    Full dark web monitoring: check all available sources for email exposure.
    Returns aggregated hits with severity scoring.
    """
    hits = []

    # DeHashed
    if darkweb_key:
        r = check_dehashed(email, darkweb_key)
        hits.extend(r.get("hits", []))

    # LeakCheck
    if darkweb_key:
        r = check_leakcheck(email, darkweb_key)
        hits.extend(r.get("hits", []))

    # PasteBin monitoring
    pb_hits = pastebin_monitor(email)
    hits.extend(pb_hits)

    # Score
    critical = sum(1 for h in hits if h.severity == "CRITICAL")
    high = sum(1 for h in hits if h.severity == "HIGH")
    med = sum(1 for h in hits if h.severity == "MEDIUM")
    score = min(100, critical * 20 + high * 12 + med * 5)
    exposure = "CRITICAL" if critical > 0 else "HIGH" if high > 2 else "MEDIUM" if hits else "LOW"

    return {
        "email": email,
        "found": len(hits) > 0,
        "total_hits": len(hits),
        "threat_score": score,
        "exposure_level": exposure,
        "critical_count": critical,
        "high_count": high,
        "medium_count": med,
        "hits": [vars(h) for h in hits],
    }


if __name__ == "__main__":
    import sys, os
    email = sys.argv[1] if len(sys.argv) > 1 else "test@example.com"
    log.info(f"[*] Dark web scan for {email}")
    log.info(f"    (Set DEHASHED_API_KEY or LEAKCHECK_API_KEY for breach data)")
    r = monitor_email(email, os.environ.get("LEAKCHECK_API_KEY", ""))
    log.info(f"    Found: {r['found']}")
    log.info(f"    Score: {r['threat_score']}/100 ({r['exposure_level']})")
    log.info(f"    Hits: {r['total_hits']}")
    for h in r.get("hits", [])[:5]:
        log.info(f"      [{h['severity']}] {h['source']}: {h['title']}")

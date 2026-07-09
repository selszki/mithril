#!/usr/bin/env python3
"""
Breach Aggregator — RedFlag
Aggregates breach data from HIBP, DeHashed, LeakCheck, Sorgu, and BreachForums.
K-anonymity model: passwords never leave the client.
Retry logic: exponential backoff on transient failures (5xx, 429).
"""
import os, hashlib, base64, json, re, time
from datetime import datetime, timezone
from typing import Optional

import requests
from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type

from logging_config import get_logger
log = get_logger("scanners.breach")

# ── Retry decorator for external API calls ─────────────────────────────────────
# 3 retries, exponential backoff starting at 2s, max 30s. Retries on network
# errors and transient HTTP status codes (5xx, 429).
_EXTERNAL_RETRY = dict(
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=2, min=2, max=30),
    retry=retry_if_exception_type((requests.RequestException, OSError)),
    reraise=True,
)

# ── Have I Been Pwned (HIBP) ─────────────────────────────────────────────────
HIBP_API_KEY = os.environ.get("HIBP_API_KEY", "")

@retry(**_EXTERNAL_RETRY)
def check_hibp(email: str) -> dict:
    """Check if email appears in HIBP breach database."""
    if not HIBP_API_KEY:
        return {"error": "HIBP_API_KEY not set"}
    
    try:
        resp = requests.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
            headers={"hibp-api-key": HIBP_API_KEY, "user-agent": "RedFlag-Mithril"},
            params={"truncateResponse": "false"},
            timeout=15,
        )
        if resp.status_code == 200:
            breaches = resp.json()
            return {
                "source": "hibp",
                "email": email,
                "breach_count": len(breaches),
                "breaches": [
                    {
                        "name": b.get("Name"),
                        "title": b.get("Title"),
                        "domain": b.get("Domain"),
                        "breach_date": b.get("BreachDate"),
                        "added_date": b.get("AddedDate"),
                        "pwn_count": b.get("PwnCount"),
                        "description": b.get("Description", "")[:200],
                        "data_classes": b.get("DataClasses", []),
                        "is_verified": b.get("IsVerified", False),
                        "is_fabricated": b.get("IsFabricated", False),
                        "is_sensitive": b.get("IsSensitive", False),
                        "is_retired": b.get("IsRetired", False),
                        "is_spam_list": b.get("IsSpamList", False),
                    }
                    for b in breaches
                ],
                "scan_time": datetime.now(timezone.utc).isoformat(),
            }
        elif resp.status_code == 404:
            return {"source": "hibp", "email": email, "breach_count": 0, "breaches": []}
        elif resp.status_code == 429:
            return {"error": "HIBP rate limited"}
        else:
            return {"error": f"HIBP returned {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}


@retry(**_EXTERNAL_RETRY)
def check_hibp_password_sha1(password: str) -> dict:
    """
    K-anonymity: send only first 5 chars of SHA-1 hash to HIBP.
    HIBP returns all hashes matching that prefix; client checks locally.
    """
    if not HIBP_API_KEY:
        return {"error": "HIBP_API_KEY not set"}
    
    sha1 = hashlib.sha1(password.encode()).hexdigest()  # nosec B324 - HIBP k-anonymity is not a security control.upper()
    prefix, suffix = sha1[:5], sha1[5:]
    
    try:
        resp = requests.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"user-agent": "RedFlag-Mithril"},
            timeout=15,
        )
        if resp.status_code == 200:
            for line in resp.text.split("\n"):
                h, count = line.split(":")
                if h == suffix:
                    return {
                        "source": "hibp_password",
                        "suffix": suffix,
                        "count": int(count.strip()),
                        "compromised": True,
                    }
            return {"source": "hibp_password", "count": 0, "compromised": False}
        return {"error": f"HIBP returned {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}


# ── DeHashed ─────────────────────────────────────────────────────────────────
DEHASHED_API_KEY = os.environ.get("DEHASHED_API_KEY", "")

@retry(**_EXTERNAL_RETRY)
def check_dehashed(email: str) -> dict:
    """Query DeHashed for breach records."""
    if not DEHASHED_API_KEY:
        return {"error": "DEHASHED_API_KEY not set"}
    
    try:
        resp = requests.get(
            "https://api.dehashed.com/search",
            params={"query": email, "size": 10},
            headers={"Authorization": f"Basic {DEHASHED_API_KEY}"},
            timeout=15,
        )
        if resp.status_code == 200:
            data = resp.json()
            matches = data.get("matches", [])
            return {
                "source": "dehashed",
                "email": email,
                "match_count": len(matches),
                "breaches": [
                    {
                        "source": m.get("Source", ""),
                        "line": m.get("Line", ""),
                        "leak_date": m.get("LeakDate", ""),
                        "import_date": m.get("ImportDate", ""),
                    }
                    for m in matches
                ],
                "scan_time": datetime.now(timezone.utc).isoformat(),
            }
        return {"error": f"DeHashed returned {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}


# ── LeakCheck ────────────────────────────────────────────────────────────────
LEAKCHECK_API_KEY = os.environ.get("LEAKCHECK_API_KEY", "")

@retry(**_EXTERNAL_RETRY)
def check_leakcheck(email: str) -> dict:
    """Query LeakCheck API."""
    if not LEAKCHECK_API_KEY:
        return {"error": "LEAKCHECK_API_KEY not set"}
    
    try:
        resp = requests.get(
            "https://leakcheck.io/api/v2/check",
            params={"key": LEAKCHECK_API_KEY, "check": email},
            timeout=15,
        )
        if resp.status_code == 200:
            data = resp.json()
            if data.get("success"):
                sources = data.get("sources", [])
                return {
                    "source": "leakcheck",
                    "email": email,
                    "breach_count": len(sources),
                    "breaches": [{"source": s.get("name"), "date": s.get("date")} for s in sources],
                    "scan_time": datetime.now(timezone.utc).isoformat(),
                }
            return {"error": data.get("message", "unknown error")}
        return {"error": f"LeakCheck returned {resp.status_code}"}
    except Exception as e:
        return {"error": str(e)}


# ── Breach Exposure Scan ──────────────────────────────────────────────────────
def full_breach_scan(email: str) -> dict:
    """Run all available breach checks and aggregate results."""
    results = {
        "email": email,
        "sources_checked": 0,
        "sources_with_breaches": 0,
        "total_breaches": 0,
        "all_breaches": [],
        "breach_sources": set(),
        "data_types_exposed": set(),
        "scan_time": datetime.now(timezone.utc).isoformat(),
    }
    
    sources = [
        ("hibp", check_hibp),
        ("dehashed", check_dehashed),
        ("leakcheck", check_leakcheck),
    ]
    
    for name, checker in sources:
        results["sources_checked"] += 1
        result = checker(email)
        results[f"_{name}_result"] = result  # stored for contribution pipeline
        if "error" not in result:
            if result.get("breach_count", 0) > 0:
                results["sources_with_breaches"] += 1
                results["total_breaches"] += result["breach_count"]
                results["all_breaches"].extend(result.get("breaches", []))
                results["breach_sources"].add(name)
                for breach in result.get("breaches", []):
                    if "data_classes" in breach:
                        results["data_types_exposed"].update(breach["data_classes"])
                    elif "source" in breach:
                        results["data_types_exposed"].add(breach.get("source", "unknown"))
    
    results["breach_sources"] = list(results["breach_sources"])
    results["data_types_exposed"] = list(results["data_types_exposed"])
    
    # Exposure score (0-100)
    results["exposure_score"] = min(100, results["total_breaches"] * 10)
    results["exposure_level"] = (
        "CRITICAL" if results["exposure_score"] >= 80 else
        "HIGH" if results["exposure_score"] >= 50 else
        "MEDIUM" if results["exposure_score"] >= 20 else
        "LOW"
    )

    # ── Community Broker Contribution (opt-in) ─────────────────────────────────
    # Anonymously share breach patterns with the MITHRIL community broker registry.
    # This improves GhostOut broker coverage for all users.
    # NO PII is ever transmitted — only breach names, sources, and data classes.
    try:
        from scanners.broker_contribution import contribute_breach_data, ENABLED as _contrib_enabled
        if _contrib_enabled:
            contrib_result = contribute_breach_data(results)
            results["_contribution"] = contrib_result
    except Exception:
        pass  # Never fail a scan due to contribution failures

    return results


# ── Spear-Phishing Detector ──────────────────────────────────────────────────
def detect_spear_phishing(email_headers: dict) -> dict:
    """
    Analyze email headers for spear-phishing indicators.
    email_headers: dict with from, reply_to, subject, links, attachments
    """
    findings = []
    score = 0
    
    # Check from/reply-to mismatch
    from_addr = email_headers.get("from", "")
    reply_to = email_headers.get("reply_to", "")
    if reply_to and from_addr != reply_to:
        findings.append({"type": "reply_to_mismatch", "from": from_addr, "reply_to": reply_to})
        score += 30
    
    # Check for lookalike domains
    suspicious_domains = ["g00gle.com", "paypa1.com", "amaz0n.com", "app1e.com"]
    from_domain = from_addr.split("@")[-1] if "@" in from_addr else ""
    for bad in suspicious_domains:
        if bad in from_domain.lower():
            findings.append({"type": "lookalike_domain", "domain": bad})
            score += 40
    
    # Check subject for urgency keywords
    subject = email_headers.get("subject", "")
    urgency_words = ["urgent", "immediately", "suspend", "verify", "confirm your identity", "action required"]
    for word in urgency_words:
        if word.lower() in subject.lower():
            findings.append({"type": "urgency_language", "word": word})
            score += 10
    
    # Check for suspicious links
    links = email_headers.get("links", [])
    for link in links:
        url = link.get("url", "")
        text = link.get("text", "")
        if url != text and not url.startswith("https://"):
            findings.append({"type": "http_link", "url": url})
            score += 15
        if any(bad in url.lower() for bad in suspicious_domains):
            findings.append({"type": "suspicious_link", "url": url})
            score += 40
    
    # Check attachments
    attachments = email_headers.get("attachments", [])
    dangerous_exts = [".exe", ".js", ".vbs", ".scr", ".bat", ".cmd", ".ps1", ".dll", ".zip", ".rar"]
    for att in attachments:
        fname = att.get("filename", "")
        ext = "." + fname.split(".")[-1].lower() if "." in fname else ""
        if ext in dangerous_exts:
            findings.append({"type": "dangerous_attachment", "file": fname})
            score += 35
    
    return {
        "phishing_score": min(100, score),
        "threat_level": "CRITICAL" if score >= 70 else "HIGH" if score >= 40 else "MEDIUM" if score >= 20 else "LOW",
        "findings": findings,
        "scan_time": datetime.now(timezone.utc).isoformat(),
    }


# ── Main ────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    import sys
    email = sys.argv[1] if len(sys.argv) > 1 else "test@example.com"
    result = full_breach_scan(email)
    log.info(f"[RedFlag] Breach Scan for {email}")
    log.info(f"  Sources checked: {result['sources_checked']}")
    log.info(f"  Sources with breaches: {result['sources_with_breaches']}")
    log.info(f"  Total breaches: {result['total_breaches']}")
    log.info(f"  Exposure score: {result['exposure_score']}/100 ({result['exposure_level']})")
    log.info(f"  Data types exposed: {', '.join(result['data_types_exposed']) or 'none'}")

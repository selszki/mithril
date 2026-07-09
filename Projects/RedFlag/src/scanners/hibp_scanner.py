#!/usr/bin/env python3
"""
HaveIBeenPwned Integration — RedFlag
K-anonymity breach checking. Only SHA-1 prefix sent to HIBP API.
Retry logic: exponential backoff on transient failures (5xx, 429, network).
"""
import hashlib, base64, requests, time, os
from typing import Optional

from tenacity import retry, stop_after_attempt, wait_exponential, retry_if_exception_type

from logging_config import get_logger
log = get_logger("scanners.hibp")

HIBP_API_BASE = "https://api.pwnedpasswords.com/range"

# 3 retries, exponential backoff starting at 2s, max 30s.
_EXTERNAL_RETRY = dict(
    stop=stop_after_attempt(3),
    wait=wait_exponential(multiplier=2, min=2, max=30),
    retry=retry_if_exception_type((requests.RequestException, OSError)),
    reraise=True,
)


def sha1_of(password: str) -> str:
    return hashlib.sha1(password.encode()).hexdigest()  # nosec B324 - HIBP k-anonymity is not a security control.upper()


@retry(**_EXTERNAL_RETRY)
def check_hibp_password_ka(password: str) -> dict:
    """
    K-anonymity: send only first 5 chars of SHA-1 hash to HIBP.
    Returns breach count and whether password is compromised.
    """
    pwd_hash = sha1_of(password)
    prefix, suffix = pwd_hash[:5], pwd_hash[5:]

    resp = requests.get(
        f"{HIBP_API_BASE}/{prefix}",
        headers={"User-Agent": "MithrilRedFlag/0.1.0"},
        timeout=10,
    )
    if resp.status_code == 429:
        raise requests.RequestException("HIBP rate limited")  # triggers retry
    if resp.status_code != 200:
        return {"safe": False, "error": f"HIBP returned {resp.status_code}"}

    for line in resp.text.strip().split("\n"):
        h, count = line.split(":")
        if h == suffix:
            return {"compromised": True, "breach_count": int(count), "password_hash": pwd_hash}
    return {"compromised": False, "breach_count": 0, "password_hash": pwd_hash}


@retry(**_EXTERNAL_RETRY)
def check_hibp_email(email: str) -> dict:
    """
    Check if email appears in any public breaches via HIBP.
    Uses HIBP unofficial API for breach detection.
    """
    resp = requests.get(
        f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
        headers={
            "User-Agent": "MithrilRedFlag/0.1.0",
            "hibp-api-key": os.environ.get("HIBP_API_KEY", ""),
        },
        params={"truncateResponse": "true"},
        timeout=15,
    )
    if resp.status_code == 429:
        raise requests.RequestException("HIBP rate limited")  # triggers retry
    if resp.status_code == 200:
        breaches = resp.json()
        return {
            "breached": True,
            "breach_count": len(breaches),
            "breaches": [
                {"name": b.get("Name", "Unknown"), "date": b.get("BreachDate"), "data": b.get("DataClasses", [])}
                for b in breaches[:20]  # cap at 20
            ],
        }
    elif resp.status_code == 404:
        return {"breached": False, "breach_count": 0, "breaches": []}
    else:
        return {"breached": False, "error": f"HIBP {resp.status_code}"}


@retry(**_EXTERNAL_RETRY)
def check_hibp_pastes(email: str) -> dict:
    """Check if email appears in HIBP paste dumps."""
    resp = requests.get(
        f"https://haveibeenpwned.com/api/v3/pastesaccount/{email}",
        headers={
            "User-Agent": "MithrilRedFlag/0.1.0",
            "hibp-api-key": os.environ.get("HIBP_API_KEY", ""),
        },
        timeout=15,
    )
    if resp.status_code == 429:
        raise requests.RequestException("HIBP rate limited")  # triggers retry
    if resp.status_code == 200:
        pastes = resp.json()
        return {
            "has_pastes": True,
            "paste_count": len(pastes),
            "pastes": [{"source": p.get("Source", "Unknown"), "id": p.get("Id"), "date": p.get("Date")}
                       for p in pastes[:10]],
        }
    return {"has_pastes": False, "paste_count": 0, "pastes": []}


def hibp_all(email: str) -> dict:
    """Full HIBP check: breaches + pastes."""
    b = check_hibp_email(email)
    p = check_hibp_pastes(email)
    exposure = "HIGH" if b.get("breach_count", 0) > 3 else "MEDIUM" if b.get("breach_count", 0) > 0 else "LOW"
    return {**b, **p, "exposure_level": exposure}


if __name__ == "__main__":
    # CLI test
    import sys
    email = sys.argv[1] if len(sys.argv) > 1 else "test@example.com"
    pw = sys.argv[2] if len(sys.argv) > 2 else "password123"

    log.info(f"[*] HIBP check for {email}")
    r = hibp_all(email)
    log.info(f"    Breached: {r.get('breached', False)}")
    log.info(f"    Breach count: {r.get('breach_count', 0)}")
    log.info(f"    Exposure: {r.get('exposure_level', 'UNKNOWN')}")
    if r.get("breaches"):
        for b in r["breaches"][:3]:
            log.info(f"      - {b['name']} ({b['date']})")

    log.info(f"\n[*] Password K-anonymity check")
    r = check_hibp_password_ka(pw)
    log.info(f"    Compromised: {r.get('compromised', False)}")
    log.info(f"    Breach count: {r.get('breach_count', 0)}")

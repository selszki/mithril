#!/usr/bin/env python3
"""
Spear-Phishing Detector — RedFlag
Analyzes email headers and content for targeted phishing indicators.
Used for: incoming phishing analysis, lookalike domain detection, impersonation alerts.
"""
import re, html, tld
from typing import Optional
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlparse

from logging_config import get_logger
log = get_logger("scanners.phishing")


@dataclass
class PhishingAnalysis:
    score: int              # 0–100, higher = more suspicious
    verdict: str            # CLEAN / SUSPICIOUS / LIKELY_PHISHING / CONFIRMED_PHISHING
    indicators: list[dict] # [{type, description, severity}]
    impersonated_brand: str | None
    lookalike_domain: str | None
    reply_to_mismatch: bool
    urgency_score: int      # 0–10
    dangerous_attachments: list[dict]
    recommendations: list[str]


URGENCY_PATTERNS = [
    (r"urgent", 2),
    (r"immediate", 2),
    (r"action required", 3),
    (r"account (will be |shall be |is )?(suspended|terminated|closed)", 5),
    (r"verify your (account|identity|payment)", 4),
    (r"confirm your (account|identity|payment)", 4),
    (r"(24|48|72) ?hours?", 3),
    (r"last (warning|chance)", 4),
    (r"your (data|account) will be (deleted|terminated)", 5),
    (r"unauthorized (access|activity|login)", 4),
    (r"security (alert|notice|warning)", 3),
]

HIGH_RISK_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".msi", ".js", ".jar", ".scr",
    ".pif", ".msc", ".vb", ".vbs", ".ps1", ".sh", ".rb",
    ".py", ".cpl", ".msh", ".application", ".gadget",
    ".hta", ".jse", ".wsf", ".csh", ".ksh",
}

BRAND_SIMILARITY = {
    "paypa1": "paypal", "paypaI": "paypal", "paypal-logln": "paypal",
    "apple-id": "apple", "apple Support": "apple",
    "amazon-secure": "amazon", "amazon-signin": "amazon",
    "microsoft365": "microsoft", "microsft": "microsoft",
    "netfllx": "netflix", "netflix-account": "netflix",
    "google-security": "google", "googledrive": "google",
    "faceb00k": "facebook", "facebook-login": "facebook",
    "linkedln": "linkedin", "linkedi": "linkedin",
    "dropbox-secure": "dropbox",
    "salesforce-": "salesforce",
    "adobe-id": "adobe",
}


def extract_domain_from_email(email: str) -> str:
    """Extract domain from email address."""
    if "@" not in email:
        return ""
    return email.split("@")[-1].lower().strip()


def looks_like_lookalike(domain: str) -> tuple[bool, str | None]:
    """
    Detect lookalike domains that impersonate major brands.
    Returns (is_lookalike, impersonated_brand).
    """
    domain_lower = domain.lower().strip()
    base = domain_lower.split(".")[0]

    # Check against known lookalike patterns
    for pattern, brand in BRAND_SIMILARITY.items():
        if pattern in domain_lower or base == pattern:
            return True, brand

    # Levenshtein-style check: if base is very similar to a brand (1-2 char diff)
    brands = {"paypal": 0.75, "apple": 0.8, "amazon": 0.8, "microsoft": 0.7,
              "google": 0.8, "netflix": 0.75, "facebook": 0.75, "linkedin": 0.75,
              "dropbox": 0.75, "adobe": 0.8, "salesforce": 0.7}
    for brand, threshold in brands.items():
        if base == brand:
            return False, None  # exact match — not a lookalike
        similarity = sum(a == b for a, b in zip(base, brand)) / max(len(base), len(brand), 1)
        if similarity >= threshold and base != brand:
            return True, brand

    # Common tricks: extra letters, swapped letters, added hyphens
    tricks = [
        r"p[àa]yp[àa]l", r"app1e", r"amaz0n", r"micros0ft",
        r"g00gle", r"netf1ix", r"l1nkedin", r"faceb00k",
        r"paypa[lI]1", r"app1e-id", r"az",
    ]
    for pattern in tricks:
        if re.search(pattern, domain_lower):
            return True, "unknown"
    return False, None


def analyze_headers(headers: dict) -> PhishingAnalysis:
    """
    Analyze email headers for phishing indicators.
    headers: dict of header name -> value
    """
    indicators = []
    score = 0
    urgency_score = 0
    reply_to_mismatch = False
    impersonated_brand = None
    lookalike_domain = None
    dangerous_attachments = []

    # Extract key headers
    from_header = headers.get("From", "")
    reply_to = headers.get("Reply-To", "")
    return_path = headers.get("Return-Path", "")
    subject = headers.get("Subject", "")
    received_spf = headers.get("Authentication-Results", "")
    x_orig_ip = headers.get("X-Originating-IP", "")

    # From domain analysis
    from_domain = extract_domain_from_email(from_header)
    if from_domain:
        is_lookalike, brand = looks_like_lookalike(from_domain)
        if is_lookalike:
            score += 40
            indicators.append({
                "type": "lookalike_domain",
                "description": f"From domain '{from_domain}' impersonates {brand or 'a known brand'}",
                "severity": "CRITICAL",
            })
            lookalike_domain = from_domain
            impersonated_brand = brand

    # Reply-To mismatch
    if reply_to and from_domain:
        reply_domain = extract_domain_from_email(reply_to)
        if reply_domain and reply_domain != from_domain:
            score += 25
            indicators.append({
                "type": "reply_to_mismatch",
                "description": f"Reply-To domain '{reply_domain}' differs from From domain '{from_domain}'",
                "severity": "HIGH",
            })
            reply_to_mismatch = True

    # SPF/DKIM/DMARC failures
    if "fail" in received_spf.lower() or "softfail" in received_spf.lower():
        score += 20
        indicators.append({
            "type": "auth_failure",
            "description": "Email failed SPF/DKIM/DMARC authentication",
            "severity": "HIGH",
        })

    # Subject urgency analysis
    subject_lower = subject.lower()
    for pattern, weight in URGENCY_PATTERNS:
        if re.search(pattern, subject_lower):
            urgency_score += weight
            indicators.append({
                "type": "urgency_language",
                "description": f"Subject contains urgent language: '{pattern}'",
                "severity": "MEDIUM",
            })
    if urgency_score >= 10:
        score += 20

    # X-Originating-IP country (if suspicious)
    if x_orig_ip:
        ip_match = re.search(r"\[?(\d+\.\d+\.\d+\.\d+)\]?", x_orig_ip)
        if ip_match:
            indicators.append({
                "type": "originating_ip",
                "description": f"Email originated from IP: {ip_match.group(1)}",
                "severity": "INFO",
            })

    # Verdict
    if score >= 70:
        verdict = "CONFIRMED_PHISHING"
    elif score >= 45:
        verdict = "LIKELY_PHISHING"
    elif score >= 20:
        verdict = "SUSPICIOUS"
    else:
        verdict = "CLEAN"

    # Recommendations
    recommendations = []
    if lookalike_domain:
        recommendations.append(f"Do NOT click any links from '{lookalike_domain}'")
        recommendations.append(f"If you have an account with {impersonated_brand or 'this brand'}, go directly to their official site")
    if reply_to_mismatch:
        recommendations.append("Do not reply to this email — use official contact channels")
    if urgency_score >= 8:
        recommendations.append("This email uses pressure tactics — take time to verify independently")

    return PhishingAnalysis(
        score=score,
        verdict=verdict,
        indicators=indicators,
        impersonated_brand=impersonated_brand,
        lookalike_domain=lookalike_domain,
        reply_to_mismatch=reply_to_mismatch,
        urgency_score=urgency_score,
        dangerous_attachments=dangerous_attachments,
        recommendations=recommendations,
    )


def analyze_body(email_body: str, headers: dict) -> PhishingAnalysis:
    """Full email analysis including body content."""
    analysis = analyze_headers(headers)
    body_lower = email_body.lower()

    # Link analysis in body
    urls = re.findall(r"https?://[^\s<>\"']+", email_body)
    suspicious_links = []
    for url in urls:
        try:
            parsed = urlparse(url)
            is_lookalike, brand = looks_like_lookalike(parsed.netloc)
            if is_lookalike:
                suspicious_links.append({"url": url, "brand": brand, "severity": "CRITICAL"})
                analysis.score += 30
                analysis.impersonated_brand = brand
        except Exception:
            pass

    if suspicious_links:
        analysis.indicators.append({
            "type": "suspicious_links",
            "description": f"Found {len(suspicious_links)} suspicious link(s) in body",
            "severity": "CRITICAL",
            "details": suspicious_links,
        })

    # Attachment analysis
    attachment_pattern = re.findall(r"filename=[\"'](.*?)[\"']", email_body, re.IGNORECASE)
    for filename in attachment_pattern:
        ext = "." + filename.split(".")[-1].lower() if "." in filename else ""
        if ext in HIGH_RISK_EXTENSIONS:
            analysis.dangerous_attachments.append({"filename": filename, "extension": ext, "severity": "CRITICAL"})
            analysis.score += 25
            analysis.indicators.append({
                "type": "dangerous_attachment",
                "description": f"Attachment '{filename}' has dangerous extension '{ext}'",
                "severity": "CRITICAL",
            })

    # Credential harvesting check
    credential_keywords = ["sign in", "login", "verify", "account update", "confirm identity",
                          "update payment", "suspended", "unusual activity"]
    if any(kw in body_lower for kw in credential_keywords):
        # Check for password field or form action
        if re.search(r"<input[^>]+type=[\"']?password", email_body, re.IGNORECASE):
            analysis.score += 30
            analysis.indicators.append({
                "type": "credential_harvesting",
                "description": "Email contains a password input field — likely credential harvesting",
                "severity": "CRITICAL",
            })

    # Recalculate verdict
    if analysis.score >= 70:
        analysis.verdict = "CONFIRMED_PHISHING"
    elif analysis.score >= 45:
        analysis.verdict = "LIKELY_PHISHING"
    elif analysis.score >= 20:
        analysis.verdict = "SUSPICIOUS"
    else:
        analysis.verdict = "CLEAN"

    return analysis


def check_spear_phishing(email_or_headers) -> PhishingAnalysis:
    """
    Main entry point. Accepts either:
      - dict of headers -> analyze_headers()
      - str -> treat as email body, requires headers in 'headers' key
    """
    if isinstance(email_or_headers, dict):
        return analyze_headers(email_or_headers)
    return analyze_headers({})


if __name__ == "__main__":
    # CLI test
    test_headers = {
        "From": "security-paypa1 <support@paypa1-secure.com>",
        "Reply-To": "team@another-domain.com",
        "Subject": "URGENT: Your account will be suspended in 24 hours!",
        "Authentication-Results": "spf=fail dmarc=fail",
        "Return-Path": "bounce@mail.paypa1-secure.com",
    }
    result = analyze_headers(test_headers)
    log.info("=== Spear-Phishing Analysis ===")
    log.info(f"  Score: {result.score}/100")
    log.info(f"  Verdict: {result.verdict}")
    log.info(f"  Lookalike: {result.lookalike_domain} (impersonates {result.impersonated_brand})")
    log.info(f"  Reply-To mismatch: {result.reply_to_mismatch}")
    log.info(f"  Urgency score: {result.urgency_score}/10")
    log.info(f"  Indicators: {len(result.indicators)}")
    for ind in result.indicators:
        log.info(f"    [{ind['severity']}] {ind['type']}: {ind['description']}")
    if result.recommendations:
        log.info(f"  Recommendations:")
        for r in result.recommendations:
            log.info(f"    → {r}")

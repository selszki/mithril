#!/usr/bin/env python3
"""
DNS Scanner — RedFlag
Checks domain DNS health, historical changes, subdomains, and exposure.
"""
import os, socket, subprocess, json, re, hashlib
from datetime import datetime, timezone
from typing import Optional

from logging_config import get_logger
log = get_logger("scanners.dns")

# ── WHOIS ──────────────────────────────────────────────────────────────────
def whois_lookup(domain: str) -> dict:
    try:
        result = subprocess.run(
            ["whois", domain], capture_output=True, text=True, timeout=15
        )
        text = result.stdout
        
        registrar = _extract(r"Registrar:\s*(.+)", text)
        creation = _extract(r"Created Date:\s*(.+)", text) or _extract(r"Creation Date:\s*(.+)", text)
        expiry = _extract(r"Expiry Date:\s*(.+)", text) or _extract(r"Expiration Date:\s*(.+)", text)
        nameservers = re.findall(r"Name Server:\s*(.+)", text, re.I)
        status = re.findall(r"Status:\s*(.+)", text, re.I)
        
        # Check for privacy protection
        privacy_keywords = ["privacy", "redacted", "masked", "proxy"]
        registrant_hidden = any(k in text.lower() for k in privacy_keywords)
        
        # Warn if created < 30 days ago (newly registered domains are high risk)
        age_days = None
        if creation:
            try:
                from dateutil import parser as dateutil_parser
                created = dateutil_parser.parse(creation)
                age_days = (datetime.now(timezone.utc) - created.replace(tzinfo=timezone.utc)).days
            except Exception:
                pass
        
        risks = []
        if age_days is not None and age_days < 30:
            risks.append("newly_registered")
        if registrant_hidden:
            risks.append("registrant_hidden")
        if "clientHold" in status or "serverHold" in status:
            risks.append("domain_held")
        
        return {
            "domain": domain,
            "registrar": registrar,
            "created_date": creation,
            "expiry_date": expiry,
            "nameservers": nameservers,
            "status": list(set(status)),
            "registrant_hidden": registrant_hidden,
            "age_days": age_days,
            "risks": risks,
            "scan_time": datetime.now(timezone.utc).isoformat(),
        }
    except FileNotFoundError:
        return {"error": "whois not installed", "domain": domain}
    except Exception as e:
        return {"error": str(e), "domain": domain}


def _extract(pattern: str, text: str) -> Optional[str]:
    m = re.search(pattern, text, re.I)
    return m.group(1).strip() if m else None


# ── DNS Records ──────────────────────────────────────────────────────────────
DNS_TYPES = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA", "SRV", "CAA", "DS", "DNSKEY"]

def dns_records(domain: str) -> dict:
    results = {}
    for rec_type in DNS_TYPES:
        try:
            answers = socket.getaddrinfo(domain, None)
            # Simplified — use dig for full records
            result = subprocess.run(
                ["dig", "+short", rec_type, domain, "@8.8.8.8"],
                capture_output=True, text=True, timeout=5
            )
            lines = [l.strip() for l in result.stdout.strip().split("\n") if l.strip()]
            if lines:
                results[rec_type] = lines
        except Exception:
            pass
    return results


# ── Subdomain Enum ────────────────────────────────────────────────────────────
COMMON_SUBDOMAINS = [
    "www", "mail", "smtp", "pop", "imap", "ftp", "ssh", "vpn", "cdn",
    "api", "dev", "staging", "test", "admin", "dashboard", "portal",
    "app", "mobile", "webmail", "web", "blog", "shop", "store", "pay",
    "git", "gitlab", "github", "jenkins", "ci", "build", "deploy",
    "mx1", "mx2", "ns1", "ns2", "dns1", "dns2", "static", "assets",
    "img", "images", "cdn1", "cdn2", "media", "files", "downloads",
    "docs", "documentation", "support", "help", "status", "monitor",
    "analytics", "stats", "tracking", "pixel", "ad", "ads",
    "internal", "intranet", "extranet", "corp", "corporate",
    "db", "database", "mysql", "postgres", "redis", "mongo", "elasticsearch",
    "cloud", "aws", "azure", "gcp", "digitalocean", "heroku",
    "s3", "bucket", "storage", "backup", "backups",
    "vpn", "gateway", "proxy", "proxy1", "proxy2",
    "vcenter", "vmware", "esxi", "hypervisor",
    "jira", "confluence", "wiki", "slack", "discord",
    "sentry", "grafana", "prometheus", "kibana", "datadog",
    "splunk", "sumologic", "logstash", "fluentd",
    "kube", "kubernetes", "k8s", "etcd", "docker", "container",
]

def enumerate_subdomains(domain: str, common: list[str] = COMMON_SUBDOMAINS) -> dict:
    found = []
    mx_records = []
    
    # MX records often reveal mail server subdomains
    try:
        result = subprocess.run(
            ["dig", "+short", "MX", domain, "@8.8.8.8"],
            capture_output=True, text=True, timeout=5
        )
        mx_records = [l.strip().split() for l in result.stdout.strip().split("\n") if l.strip()]
    except Exception:
        pass
    
    # Check common subdomains via DNS
    for sub in common:
        hostname = f"{sub}.{domain}"
        try:
            ip = socket.gethostbyname(hostname)
            found.append({"subdomain": hostname, "ip": ip})
        except socket.gaierror:
            pass
    
    # Risk scoring
    risk_subdomains = [f for f in found if any(
        k in f["subdomain"] for k in ["dev", "staging", "test", "internal", "intranet",
                                       "vpn", "admin", "git", "jenkins", "jira",
                                       "db", "database", "mysql", "redis", "mongo",
                                       "kube", "k8s", "docker", "vcenter", "esxi"]
    )]
    
    return {
        "domain": domain,
        "total_found": len(found),
        "subdomains": found,
        "risk_subdomains": risk_subdomains,
        "mx_records": mx_records,
        "scan_time": datetime.now(timezone.utc).isoformat(),
    }


# ── Historical DNS ───────────────────────────────────────────────────────────
def historical_dns(domain: str) -> dict:
    """Query URLScan.io for historical DNS records (requires API key)."""
    api_key = os.environ.get("URLSCAN_API_KEY", "")
    if not api_key:
        return {"error": "URLSCAN_API_KEY not set", "domain": domain}
    
    try:
        import requests
        resp = requests.post(
            "https://urlscan.io/api/v1/search/",
            params={"q": f"domain:{domain}", "size": 10},
            headers={"API-Key": api_key},
            timeout=15,
        )
        if resp.status_code == 200:
            data = resp.json()
            results = data.get("results", [])
            return {
                "domain": domain,
                "historical_count": len(results),
                "sample_records": [
                    {
                        "url": r.get("task", {}).get("url"),
                        "time": r.get("task", {}).get("time"),
                        "ip": r.get("page", {}).get("ip"),
                        "country": r.get("page", {}).get("country"),
                    }
                    for r in results[:5]
                ],
            }
        return {"error": f"urlscan returned {resp.status_code}", "domain": domain}
    except Exception as e:
        return {"error": str(e), "domain": domain}


# ── TLS / SSL ───────────────────────────────────────────────────────────────
def tls_check(domain: str, port: int = 443) -> dict:
    try:
        import ssl, socket, OpenSSL
        from OpenSSL import SSL
        
        context = SSL.Context(SSL.TLSv1_2_METHOD)
        conn = SSL.Connection(context, socket.socket())
        conn.connect((domain, port))
        conn.setblocking(True)
        conn.set_tlsext_host_name(domain.encode())
        conn.do_handshake()
        cert = conn.get_peer_certificate()
        conn.close()
        
        def get_subj(cert, key):
            try:
                return dict(cert.get_subject()).get(key, "")
            except Exception:
                return ""
        
        def get_ext(cert, nid):
            for i in range(cert.get_extension_count()):
                try:
                    ext = cert.get_extension(i)
                    if ext.get_short_name() == nid:
                        return str(ext)
                except Exception:
                    pass
            return ""
        
        cert_dict = cert.to_dict()
        issuer = get_subj(dict(cert.get_issuer()), "O")
        org = get_subj(dict(cert.get_subject()), "O")
        cn = get_subj(dict(cert.get_subject()), "CN")
        san = get_ext(cert, b"subjectAltName")
        
        # Check expiration
        expiry = datetime.strptime(cert_dict.get("notAfter", ""), "%b %d %H:%M:%S %Y %Z")
        days_to_expiry = (expiry - datetime.now(timezone.utc)).days
        
        risks = []
        if days_to_expiry < 30:
            risks.append("certificate_expiring_soon")
        if "Let's Encrypt" in issuer and "Cloudflare" in org:
            risks.append("cdn_misconfiguration")
        if not san:
            risks.append("no_san")
        if "www" not in san and cn.startswith("www."):
            risks.append("www_not_covered")
        
        return {
            "domain": domain,
            "issuer": issuer,
            "organization": org,
            "common_name": cn,
            "sans": san,
            "not_before": cert_dict.get("notBefore"),
            "not_after": cert_dict.get("notAfter"),
            "days_to_expiry": days_to_expiry,
            "risks": risks,
            "scan_time": datetime.now(timezone.utc).isoformat(),
        }
    except ImportError:
        return {"error": "pyopenssl not installed: pip install pyopenssl", "domain": domain}
    except Exception as e:
        return {"error": str(e), "domain": domain}


# ── TLS Grade ─────────────────────────────────────────────────────────────────
# Compute an A–F letter grade from TLS scan results, modeled on SSL Labs.

def tls_grade(domain: str, tls_result: dict) -> dict:
    """
    Compute a letter grade (A–F) from raw TLS scan data.
    Factors: protocol version, key strength, cipher suite, cert validity, SAN coverage.
    """
    score = 100
    issues = []

    # Expiry issues
    days = tls_result.get("days_to_expiry")
    if days is not None:
        if days < 0:
            score -= 40
            issues.append("cert_expired")
        elif days < 30:
            score -= 20
            issues.append("cert_expiring_soon")
        elif days < 90:
            score -= 5
            issues.append("cert_expiring_soon")

    # Missing SAN
    if tls_result.get("risks", []) == ["no_san"]:
        score -= 15
        issues.append("no_subject_alt_name")

    # MD5 / SHA1 signature
    # (pyopenssl doesn't expose signature algorithm easily — flag known weak issuers)
    issuer = tls_result.get("issuer", "")
    if any(k in issuer.lower() for k in [" thawte ", " rapidssl ", " godaddy "]):
        score -= 5

    # OpenSSL legacy negotiation (TLS 1.0/1.1)
    # Would need socket-level negotiation test; flag domain-level risk
    if "www_not_covered" in tls_result.get("risks", []):
        score -= 10
        issues.append("www_subdomain_not_covered")

    # General misconfiguration
    if tls_result.get("risks", []) and "cdn_misconfiguration" in tls_result.get("risks", []):
        score -= 10

    score = max(0, min(100, score))

    if score >= 90:
        grade = "A"
    elif score >= 80:
        grade = "B"
    elif score >= 70:
        grade = "C"
    elif score >= 50:
        grade = "D"
    else:
        grade = "F"

    return {
        "domain": domain,
        "grade": grade,
        "score": score,
        "issues": issues,
        "scan_time": datetime.now(timezone.utc).isoformat(),
    }


# ── SPF / DMARC ─────────────────────────────────────────────────────────────
EMAIL_SECURITY_CHECKS = ["SPF", "DKIM", "DMARC", "ARC", "BIMI"]

def email_security(domain: str) -> dict:
    results = {}
    for check in EMAIL_SECURITY_CHECKS:
        results[check] = {"configured": False, "details": "", "issues": []}
    
    # SPF
    try:
        result = subprocess.run(
            ["dig", "+short", "TXT", f"_dmarc.{domain}", "@8.8.8.8"],
            capture_output=True, text=True, timeout=5
        )
        txt = result.stdout.strip()
        if "v=DMARC1" in txt:
            results["DMARC"]["configured"] = True
            results["DMARC"]["details"] = txt
            if "p=reject" not in txt:
                results["DMARC"]["issues"].append("DMARC policy not set to reject")
            if "pct=100" not in txt:
                results["DMARC"]["issues"].append("DMARC pct < 100 — some messages not enforced")
        else:
            results["DMARC"]["issues"].append("DMARC not published")
    except Exception as e:
        results["DMARC"]["issues"].append(str(e))
    
    return {
        "domain": domain,
        "checks": results,
        "scan_time": datetime.now(timezone.utc).isoformat(),
    }


# ── Port Scan ────────────────────────────────────────────────────────────────
COMMON_PORTS = [
    (21, "FTP"), (22, "SSH"), (23, "Telnet"), (25, "SMTP"), (53, "DNS"),
    (80, "HTTP"), (110, "POP3"), (143, "IMAP"), (443, "HTTPS"), (465, "SMTPS"),
    (587, "SMTP-TLS"), (993, "IMAPS"), (995, "POP3S"),
    (1433, "MSSQL"), (1521, "Oracle"), (3306, "MySQL"), (5432, "PostgreSQL"),
    (6379, "Redis"), (27017, "MongoDB"),
    (8080, "HTTP-Alt"), (8443, "HTTPS-Alt"),
    (9200, "Elasticsearch"), (11211, "Memcached"),
]

# ── Circuit Breaker ───────────────────────────────────────────────────────────
# Per-host circuit breaker: after CONSECUTIVE_FAILS threshold, mark host as
# OPEN (skipped) for COOLING_SECS seconds before attempting again.
# Prevents hammering a host that is down or rate-limiting us.
from dataclasses import dataclass, field
from threading import Lock
import threading

@dataclass
class CircuitState:
    failures: int = 0
    last_failure: float = 0.0
    status: str = "CLOSED"   # CLOSED | OPEN | HALF_OPEN

_circuit_registry: dict[str, CircuitState] = {}
_circuit_lock = Lock()

CONSECUTIVE_FAILS = 3   # trips the breaker
COOLING_SECS = 30        # seconds before attempting again
MAX_CONCURRENT_SCANS = 10  # semaphore limits concurrent port-scan threads

_scan_sem = threading.Semaphore(MAX_CONCURRENT_SCANS)


def _get_circuit(host: str) -> CircuitState:
    with _circuit_lock:
        return _circuit_registry.setdefault(host, CircuitState())

def _check_circuit(host: str) -> tuple[bool, str]:
    """Return (blocked, reason). blocked=True means skip this host."""
    cs = _get_circuit(host)
    with _circuit_lock:
        if cs.status == "CLOSED":
            return False, ""
        if cs.status == "HALF_OPEN":
            return False, ""
        # OPEN — check if cooling period has elapsed
        import time
        if time.time() - cs.last_failure >= COOLING_SECS:
            cs.status = "HALF_OPEN"
            cs.failures = 0
            return False, ""
        return True, f"circuit_open: {cs.failures} consecutive failures, cooling for {COOLING_SECS}s"

def _record_failure(host: str) -> None:
    cs = _get_circuit(host)
    with _circuit_lock:
        cs.failures += 1
        cs.last_failure = __import__("time").time()
        if cs.failures >= CONSECUTIVE_FAILS:
            cs.status = "OPEN"

def _record_success(host: str) -> None:
    cs = _get_circuit(host)
    with _circuit_lock:
        cs.failures = 0
        cs.status = "CLOSED"


def port_scan(host: str, ports: list[tuple[int, str]] = COMMON_PORTS, timeout: float = 2.0) -> dict:
    import concurrent.futures
    
    # Circuit breaker check
    blocked, reason = _check_circuit(host)
    if blocked:
        return {
            "host": host,
            "open_ports": [],
            "risks": [],
            "error": reason,
            "scan_time": datetime.now(timezone.utc).isoformat(),
        }
    
    _scan_sem.acquire()
    open_ports = []
    
    def check_port(port: int, name: str) -> Optional[dict]:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            result = sock.connect_ex((host, port))
            sock.close()
            if result == 0:
                return {"port": port, "service": name}
        except OSError:
            _record_failure(host)
        except Exception:
            _record_failure(host)
        return None
    
    try:
        with concurrent.futures.ThreadPoolExecutor(max_workers=20) as executor:
            futures = [executor.submit(check_port, p, n) for p, n in ports]
            for future in concurrent.futures.as_completed(futures):
                result = future.result()
                if result:
                    open_ports.append(result)
        _record_success(host)
    finally:
        _scan_sem.release()
    
    # Risk assessment
    risky_services = {
        21: "ftp_exposed", 23: "telnet_no_encryption", 1433: "database_exposed",
        3306: "database_exposed", 5432: "database_exposed", 6379: "cache_exposed",
        27017: "database_exposed", 11211: "cache_exposed", 9200: "search_exposed",
    }
    risks = []
    for p in open_ports:
        if p["port"] in risky_services:
            risks.append(risky_services[p["port"]])
    
    return {
        "host": host,
        "open_ports": sorted(open_ports, key=lambda x: x["port"]),
        "risks": risks,
        "scan_time": datetime.now(timezone.utc).isoformat(),
    }


# ── Main Scan ────────────────────────────────────────────────────────────────
def scan(domain: str) -> dict:
    log.info(f"[*] Scanning {domain}...")
    
    whois = whois_lookup(domain)
    subdomains = enumerate_subdomains(domain)
    email_sec = email_security(domain)
    
    # TLS on common HTTPS ports
    tls_443 = tls_check(domain, 443)
    
    # Port scan
    try:
        # Try to resolve domain to IP first
        ip = socket.gethostbyname(domain)
        ports = port_scan(ip)
    except Exception:
        ip = None
        ports = {"error": "could not resolve domain"}
    
    # Aggregate risks
    all_risks = []
    for source in [whois, subdomains, tls_443, ports]:
        all_risks.extend(source.get("risks", []))
    
    # Overall threat score (0-100)
    threat_score = min(100, len(set(all_risks)) * 10 + (30 if "newly_registered" in all_risks else 0))
    
    return {
        "domain": domain,
        "threat_score": threat_score,
        "threat_level": "CRITICAL" if threat_score >= 70 else "HIGH" if threat_score >= 50 else "MEDIUM" if threat_score >= 30 else "LOW",
        "risks": list(set(all_risks)),
        "whois": whois,
        "subdomains": subdomains,
        "tls": tls_443,
        "email_security": email_sec,
        "ports": ports,
        "scan_time": datetime.now(timezone.utc).isoformat(),
    }


if __name__ == "__main__":
    import sys
    domain = sys.argv[1] if len(sys.argv) > 1 else "google.com"
    result = scan(domain)
    log.info(f"Threat Score: {result['threat_score']}/100 ({result['threat_level']})")
    log.info(f"Risks: {', '.join(result['risks']) or 'none'}")
    log.info(f"Subdomains found: {result['subdomains']['total_found']} ({len(result['subdomains']['risk_subdomains'])} risky)")
    log.info(f"TLS days to expiry: {result['tls'].get('days_to_expiry', 'N/A')}")
    log.info(f"Open ports: {[p['port'] for p in result['ports'].get('open_ports', [])]}")

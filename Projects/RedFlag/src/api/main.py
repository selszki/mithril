#!/usr/bin/env python3
"""
RedFlag API — Personal Threat Monitor
FastAPI backend for continuous threat monitoring.
"""
import os, sqlite3, re
import ipaddress
from fastapi import FastAPI, HTTPException, Request, Depends, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional
from fastapi import Header

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from logging_config import get_logger
log = get_logger("api.main")

from scanners.dns_scanner import scan as dns_scan, tls_check, email_security, port_scan, tls_grade
from scanners.breach_aggregator import (
    full_breach_scan, check_hibp, check_hibp_password_sha1,
    detect_spear_phishing, check_dehashed, check_leakcheck,
)
from scanners.hibp_scanner import hibp_all, check_hibp_password_ka
from scanners.darkweb_scanner import monitor_email
from scanners.phishing_detector import analyze_headers, analyze_body, check_spear_phishing

from monitor.scheduler import (
    init_db, add_entry, remove_entry, run_full_scan,
    get_status, start_scheduler, MonitorEntry,
    get_breach_delta, set_scheduler_enabled, is_scheduler_enabled,
)
from monitor.alerter import (
    create_alert, get_unresolved_alerts, mark_resolved,
    get_alert_summary, resolve_all_alerts, send_slack_alert, send_teams_alert,
    AlertType, AlertSeverity, EscalationLevel, _ensure_db,
)
from alerts.triage import triage_alert, score_to_severity
from models import (
    MonitorEntryCreate, Alert, AlertCreate, DashboardSummary,
    ApiResponse, ExposureLevel, ThreatLevel, ScanType,
    FullScanResult, BreachResult, HIBPResult, DarkWebResult,
    DNSScanResult, PhishingResult,
)
from api.auth import (
    create_key, list_keys, revoke_key, validate_key, check_scope,
    get_api_key, require_scope, APIKey, KeyScope,
)
from observer.routes import router as observer_router
from api.sso_routes import router as sso_router
from webhook_receiver.webhook_receiver import router as webhook_router

ALLOWED_ORIGINS = [
    o.strip()
    for o in os.environ.get(
        "ALLOWED_ORIGINS",
        "http://localhost:3000,http://localhost:5173,http://127.0.0.1:3000,http://127.0.0.1:5173",
    ).split(",")
    if o.strip() and o.strip() != "*"
]
if not ALLOWED_ORIGINS:
    # Hard fail-closed: never default to wildcard. If you really want to
    # allow every origin, set ALLOWED_ORIGINS="*" explicitly (and accept the
    # risk that credentials are still disallowed by the middleware below).
    ALLOWED_ORIGINS = []

limiter = Limiter(key_func=get_remote_address, default_limits=["60/minute"])


def get_client_ip(request: Request) -> str:
    """Extract real client IP, preferring X-Forwarded-For only when the
    immediate peer is a trusted proxy.

    Without this guard, a client can spoof the header to bypass per-IP rate
    limits and pollute the audit log with attacker-controlled IPs. If you
    deploy behind a known proxy, list its CIDR(s) in REDFLAG_TRUSTED_PROXIES
    (comma-separated, e.g. "10.0.0.0/8,127.0.0.1/32").
    """
    client_host = request.client.host if request.client else "unknown"
    trusted = [
        ipaddress.ip_network(c.strip(), strict=False)
        for c in os.environ.get("REDFLAG_TRUSTED_PROXIES", "127.0.0.1/32,::1/128").split(",")
        if c.strip()
    ]
    try:
        peer = ipaddress.ip_address(client_host)
        if any(peer in net for net in trusted):
            forwarded = request.headers.get("x-forwarded-for", "")
            if forwarded:
                return forwarded.split(",")[0].strip()
    except ValueError:
        pass
    return client_host


@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("[RedFlag] Starting personal threat monitor...")
    init_db()
    # Scheduler defaults ON for active entries (REDFLAG_SCHEDULER=0 to disable)
    if os.environ.get("REDFLAG_SCHEDULER", "1") != "0":
        start_scheduler()
    yield
    log.info("[RedFlag] Shutting down...")


app = FastAPI(
    title="RedFlag API",
    version="0.1.0",
    description="Personal threat monitor — breach, DNS, spear-phishing, dark web",
    lifespan=lifespan,
)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Mount Observer routes (agent registry + code review)
app.include_router(observer_router)
app.include_router(sso_router)
app.include_router(webhook_router)


# ── Audit Logging ─────────────────────────────────────────────────────────
def _init_audit_db():
    """Create the audit log table if it doesn't exist."""
    conn = sqlite3.connect(os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db"))
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            occurred_at TEXT DEFAULT CURRENT_TIMESTAMP,
            actor TEXT,          -- API key prefix or IP
            method TEXT,
            path TEXT,
            status_code INTEGER,
            duration_ms INTEGER,
            request_size_bytes INTEGER,
            user_agent TEXT,
            ip_address TEXT,
            api_key_id TEXT
        )
    """)
    conn.commit()
    conn.close()


@app.middleware("http")
async def audit_logging_middleware(request: Request, call_next):
    """Log every API request with timing, auth status, and response code."""
    _init_audit_db()
    start = datetime.now(timezone.utc)
    path = request.url.path

    # Skip health checks and static files from audit
    if path in ("/health", "/docs", "/openapi.json", "/redoc"):
        return await call_next(request)

    body_size = request.headers.get("content-length", "0")
    try:
        body_size = int(body_size)
    except ValueError:
        body_size = 0

    api_key_id = None
    key = getattr(request.state, "api_key", None)
    if key:
        api_key_id = key.key_id

    ip = get_client_ip(request)
    ua = request.headers.get("user-agent", "")

    response = await call_next(request)
    duration_ms = int((datetime.now(timezone.utc) - start).total_seconds() * 1000)

    # Log asynchronously to not block response
    try:
        conn = sqlite3.connect(os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db"), timeout=1)
        cur = conn.cursor()
        cur.execute("""
            INSERT INTO audit_log (occurred_at, actor, method, path, status_code, duration_ms, request_size_bytes, user_agent, ip_address, api_key_id)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """, (start.isoformat(), api_key_id or ip, request.method, path, response.status_code, duration_ms, body_size, ua[:200], ip, api_key_id))
        conn.commit()
        conn.close()
    except Exception:
        pass  # never fail a request due to audit logging

    return response


# ── Input Validation Helpers ─────────────────────────────────────────────
# Strict domain: must have at least one dot (proper FQDN) and TLD ≥ 2 chars.
# Guards against: bare IPs (192.168.1.1 → not a domain), hostnames without dots,
# injection chars, and overly long inputs.
_DOMAIN_RE = re.compile(r"^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.[A-Za-z0-9-]{1,63}){0,}(\.[A-Za-z]{2,})$")
# IP check uses Python's stdlib — catches 192.168.1.999 correctly.

def _is_valid_ip(ip: str) -> bool:
    """Validate IPv4 address using the standard library."""
    try:
        ipaddress.IPv4Address(ip)
        return True
    except ipaddress.AddressValueError:
        return False

def validate_domain(domain: str) -> str:
    """Validate and sanitise a domain string (FQDN) or IPv4 address."""
    if not domain or len(domain) > 253:
        raise HTTPException(400, {"error": "invalid_domain", "message": "Domain is empty or too long"})
    if any(c in domain for c in "\"'`$\n\r\t\\"):
        raise HTTPException(400, {"error": "invalid_domain", "message": "Domain contains forbidden characters"})
    if _is_valid_ip(domain):
        return domain.strip().lower()
    if not _DOMAIN_RE.match(domain):
        raise HTTPException(400, {"error": "invalid_domain", "message": f"'{domain}' is not a valid domain or IP address"})
    return domain.strip().lower()

def validate_host(host: str) -> str:
    """Validate a host (domain or IP) for port scanning. Same rules as validate_domain."""
    return validate_domain(host)


# ── Security Headers ──────────────────────────────────────────────────────
@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    """Add security headers to every response."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    return response


# ── Request Body Size Limit ───────────────────────────────────────────────
@app.middleware("http")
async def body_size_limit_middleware(request: Request, call_next):
    """Refuse requests with body larger than 64 KB before any parsing."""
    CONTENT_LENGTH_LIMIT = 64 * 1024  # 64 KB
    content_length = request.headers.get("content-length", "")
    if content_length:
        try:
            if int(content_length) > CONTENT_LENGTH_LIMIT:
                return JSONResponse(
                    status_code=413,
                    content={
                        "error": "payload_too_large",
                        "message": f"Request body exceeds {CONTENT_LENGTH_LIMIT // 1024} KB limit",
                    }
                )
        except ValueError:
            pass
    return await call_next(request)


# ── Health ──────────────────────────────────────────────────────────────────
@app.get("/health")
async def health():
    return {"status": "ok", "service": "redflag", "time": datetime.now(timezone.utc).isoformat()}


# ── API Key Management ───────────────────────────────────────────────────
@app.post("/keys", dependencies=[Depends(require_scope(KeyScope.ADMIN))], tags=["auth"])
async def post_create_key(request: Request, body: dict):
    """
    Create a new API key. Returns the full key once (shown only here).
    Optionally accepts X-Admin-Secret to grant ADMIN scope on creation.
    """
    user_email = body.get("user_email", "anonymous@redflag.local")
    name = body.get("name", "RedFlag Key")
    scopes_raw = body.get("scopes", ["read", "write"])
    scopes = [KeyScope(s) for s in scopes_raw]
    rate_limit = body.get("rate_limit", 60)

    admin_secret = request.headers.get("x-admin-secret", "")
    if admin_secret == os.environ.get("REDFLAG_ADMIN_SECRET", ""):
        scopes = [KeyScope.READ, KeyScope.WRITE, KeyScope.ADMIN]

    return create_key(user_email, name, scopes, rate_limit)


@app.get("/keys", dependencies=[Depends(get_api_key)])
async def get_list_keys(x_api_key: str = Header(None)):
    """List all API keys for the authenticated user (no full key shown)."""
    key = validate_key(x_api_key)
    if not key:
        raise HTTPException(401, "Invalid API key")
    keys = list_keys(key.user_email)
    return {"keys": [{
        "key_id": k.key_id,
        "key_prefix": k.key_prefix,
        "name": k.name,
        "scopes": [s.value for s in k.scopes],
        "rate_limit": k.rate_limit,
        "last_used": k.last_used,
        "created_at": k.created_at,
        "active": k.active,
    } for k in keys], "count": len(keys)}


@app.delete("/keys/{key_id}", dependencies=[Depends(require_scope(KeyScope.ADMIN))])
async def delete_revoke_key(
    request: Request,
    key_id: str,
    x_api_key: str = Header(None),
):
    """Revoke an API key (requires ADMIN scope)."""
    key = validate_key(x_api_key)
    if not key:
        raise HTTPException(401, "Invalid API key")
    return revoke_key(key_id, key.user_email)


@app.get("/auth/me", dependencies=[Depends(get_api_key)])
async def get_auth_me(x_api_key: str = Header(None)):
    """Get current authenticated key info."""
    key = validate_key(x_api_key)
    return {
        "key_id": key.key_id,
        "key_prefix": key.key_prefix,
        "user_email": key.user_email,
        "name": key.name,
        "scopes": [s.value for s in key.scopes],
        "rate_limit": key.rate_limit,
        "created_at": key.created_at,
        "last_used": key.last_used,
    }


@app.get("/auth/sso/me")
async def sso_auth_me(authorization: str = Header(None, alias="Authorization")):
    """
    Get current SSO user identity from a Bearer JWT token.
    Alternative to /auth/me for users who authenticated via Mithril SSO.
    """
    from api.sso_client import validate_sso_token, check_status
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, {"error": "missing_token", "message": "Authorization: Bearer <SSO JWT> required"})
    claims = validate_sso_token(authorization[7:])
    if not claims:
        raise HTTPException(401, {"error": "invalid_token", "message": "SSO token invalid or expired"})
    return {
        "user_id": claims.get("sub"),
        "email": claims.get("email"),
        "tier": claims.get("tier", "free"),
        "products": claims.get("products", []),
        "session_id": claims.get("session_id"),
        "iss": claims.get("iss"),
        "source": "sso",
    }


# ── Dashboard ───────────────────────────────────────────────────────────
@app.get("/dashboard/summary", response_model=DashboardSummary, dependencies=[Depends(get_api_key)])
async def dashboard_summary(request: Request):
    """High-level threat summary across all monitored entries."""
    client = get_client_ip(request)
    conn = sqlite3.connect(os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db"))
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) as cnt FROM monitored_entries WHERE active=1")
    total = cur.fetchone()["cnt"]

    cur.execute(
        "SELECT exposure_level, COUNT(*) as cnt FROM monitored_entries WHERE active=1 GROUP BY exposure_level"
    )
    by_level = {r["exposure_level"]: r["cnt"] for r in cur.fetchall()}

    cur.execute(
        "SELECT COUNT(*) as total, SUM(CASE WHEN resolved=0 THEN 1 ELSE 0 END) as unresolved FROM alerts"
    )
    a = cur.fetchone()
    conn.close()

    return DashboardSummary(
        total_monitored=total,
        critical=by_level.get("CRITICAL", 0),
        high=by_level.get("HIGH", 0),
        medium=by_level.get("MEDIUM", 0),
        low=by_level.get("LOW", 0),
        total_alerts=a["total"] or 0,
        unresolved_alerts=a["unresolved"] or 0,
    )


@app.get("/dashboard/timeline", dependencies=[Depends(get_api_key)])
async def dashboard_timeline(
    request: Request,
    email: str = "",
    days: int = 30,
):
    """Get threat score history for an email over N days."""
    if not email:
        return {"data": []}
    from dashboard.routes import get_exposure_timeline
    rows = get_exposure_timeline(email, days)
    return {"data": rows}


@app.get("/dashboard/breach-sources", dependencies=[Depends(get_api_key)])
async def dashboard_breach_sources(
    request: Request,
    email: str = "",
):
    """Get breach source breakdown for an email."""
    if not email:
        return {"data": {"hibp": 0, "dehashed": 0, "leakcheck": 0}}
    from dashboard.routes import get_breach_source_breakdown
    breakdown = get_breach_source_breakdown(email)
    return {"data": breakdown}


# ── Domain / DNS ────────────────────────────────────────────────────────────
@app.get("/scan/domain/{domain}", dependencies=[Depends(get_api_key)])
@limiter.limit("20/minute")
async def scan_domain(request: Request, domain: str):
    """Full DNS threat scan for a domain."""
    domain = validate_domain(domain)
    result = dns_scan(domain)
    return result


@app.get("/scan/tls/{domain}", dependencies=[Depends(get_api_key)])
@limiter.limit("20/minute")
async def scan_tls(request: Request, domain: str):
    """TLS certificate check."""
    domain = validate_domain(domain)
    result = tls_check(domain)
    return result


@app.get("/scan/email-security/{domain}", dependencies=[Depends(get_api_key)])
@limiter.limit("20/minute")
async def scan_email_security(request: Request, domain: str):
    """SPF/DMARC/DKIM check."""
    domain = validate_domain(domain)
    result = email_security(domain)
    return result


@app.get("/scan/ports/{host}", dependencies=[Depends(get_api_key)])
@limiter.limit("10/minute")
async def scan_ports(request: Request, host: str):
    """Port scan (rate limited to prevent abuse)."""
    host = validate_host(host)
    result = port_scan(host)
    return result


# ── Breach ──────────────────────────────────────────────────────────────────
@app.get("/breach/{email}", dependencies=[Depends(get_api_key)])
@limiter.limit("20/minute")
async def check_email_breach(request: Request, email: str):
    """Full breach scan across all integrated sources."""
    result = full_breach_scan(email)
    return result


@app.get("/breach/hibp/{email}", dependencies=[Depends(get_api_key)])
@limiter.limit("20/minute")
async def check_hibp_breach(request: Request, email: str):
    """HIBP-only breach check."""
    result = check_hibp(email)
    return result


@app.post("/breach/password-check", dependencies=[Depends(get_api_key)])
@limiter.limit("10/minute")
async def check_password_breach(request: Request, password: str):
    """
    K-anonymity password check via HIBP.
    Only first 5 chars of SHA-1 hash are sent to HIBP.
    """
    result = check_hibp_password_sha1(password)
    return result


# ── Dark Web ─────────────────────────────────────────────────────────────────
@app.get("/darkweb/{email}", dependencies=[Depends(get_api_key)])
@limiter.limit("20/minute")
async def darkweb_scan(request: Request, email: str):
    """Dark web monitoring scan."""
    api_key = os.environ.get("LEAKCHECK_API_KEY", "")
    result = monitor_email(email, api_key)
    return result


# ── Spear-Phishing ──────────────────────────────────────────────────────────
@app.post("/phishing/analyze", dependencies=[Depends(get_api_key)])
@limiter.limit("20/minute")
async def analyze_phishing(request: Request, headers: dict):
    """Analyze email headers for spear-phishing indicators."""
    result = analyze_headers(headers)
    return {
        "score": result.score,
        "verdict": result.verdict,
        "indicators": result.indicators,
        "impersonated_brand": result.impersonated_brand,
        "lookalike_domain": result.lookalike_domain,
        "reply_to_mismatch": result.reply_to_mismatch,
        "urgency_score": result.urgency_score,
        "dangerous_attachments": result.dangerous_attachments,
        "recommendations": result.recommendations,
        "scan_time": datetime.now(timezone.utc).isoformat(),
    }


# ── Monitoring ──────────────────────────────────────────────────────────────
@app.post("/monitor/add", dependencies=[Depends(get_api_key)])
@limiter.limit("10/minute")
async def add_to_monitor(request: Request, entry: MonitorEntryCreate):
    """Add email/domain to continuous monitoring."""
    result = add_entry(entry.email, entry.domain, entry.scan_interval_hours)
    if result["status"] == "added":
        return {"status": "added", **result}
    raise HTTPException(400, result.get("message", "Failed to add entry"))


@app.delete("/monitor/{email}")
@limiter.limit("10/minute")
async def delete_from_monitor(request: Request, email: str):
    """Remove email from monitoring."""
    result = remove_entry(email)
    if result["status"] == "removed":
        return result
    raise HTTPException(404, "Entry not found")


@app.get("/monitor/status", dependencies=[Depends(get_api_key)])
@limiter.limit("30/minute")
async def monitor_status(request: Request, email: Optional[str] = None):
    """Get monitoring status for all or a specific entry."""
    result = get_status(email) if email else get_status()
    if "error" in result:
        raise HTTPException(404, result["error"])
    return result


@app.post("/monitor/scan", dependencies=[Depends(get_api_key)])
@limiter.limit("5/minute")
async def trigger_scan(request: Request, email: str, domain: str = ""):
    """Manually trigger a full scan on a monitored entry."""
    result = run_full_scan(email, domain)
    return result


@app.get("/monitor/trends", dependencies=[Depends(get_api_key)])
@limiter.limit("30/minute")
async def monitor_trends(request: Request, email: str = "", days: int = 30):
    """
    Get historical threat score time-series for an email.
    Returns daily max/avg scores over the requested window.
    """
    if not email:
        raise HTTPException(400, {"error": "missing_email", "message": "email query param required"})
    from dashboard.routes import get_exposure_timeline
    rows = get_exposure_timeline(email, days)
    return {"email": email, "days": days, "data": rows, "scan_time": datetime.now(timezone.utc).isoformat()}


@app.get("/monitor/breach-delta/{email}", dependencies=[Depends(get_api_key)])
@limiter.limit("20/minute")
async def monitor_breach_delta(request: Request, email: str):
    """
    Get newly detected breaches since the last scan.
    Shows which breaches are NEW compared to the previous scan.
    """
    delta = get_breach_delta(email)
    if delta.get("total_new", 0) > 0:
        return delta
    # Return 200 even when no delta — caller can check total_new
    return delta


@app.post("/monitor/scheduler", dependencies=[Depends(require_scope(KeyScope.ADMIN))])
@limiter.limit("10/minute")
async def toggle_scheduler(request: Request, enabled: bool):
    """
    Enable or disable the background scheduler.
    Requires ADMIN scope.
    """
    result = set_scheduler_enabled(enabled)
    return result


@app.get("/monitor/scheduler", dependencies=[Depends(get_api_key)])
@limiter.limit("30/minute")
async def get_scheduler_status(request: Request):
    """Get current scheduler enabled/disabled status."""
    return {"scheduler_enabled": is_scheduler_enabled()}


# ── TLS Grade ───────────────────────────────────────────────────────────────
@app.get("/scan/tls-grade/{domain}", dependencies=[Depends(get_api_key)])
@limiter.limit("20/minute")
async def scan_tls_grade(request: Request, domain: str):
    """
    Compute a letter grade (A–F) for a domain's TLS configuration.
    Combines raw TLS cert check + structural scoring.
    """
    domain = validate_domain(domain)
    raw = tls_check(domain)
    if "error" in raw:
        return raw
    grade_result = tls_grade(domain, raw)
    return grade_result


# ── Alerts ──────────────────────────────────────────────────────────────────
@app.get("/alerts", dependencies=[Depends(get_api_key)])
@limiter.limit("30/minute")
async def list_alerts(request: Request, status: Optional[str] = None):
    """List active alerts."""
    result = get_unresolved_alerts(status)
    return result


@app.post("/alerts")
@limiter.limit("30/minute")
async def create_alert_ep(request: Request, alert: AlertCreate):
    """Create a new alert."""
    result = create_alert(
        alert_type=AlertType(alert.alert_type),
        severity=AlertSeverity(alert.severity),
        entry_id=alert.entry_id,
        message=alert.message,
    )
    return {"status": "created", "alert_id": result}


@app.post("/alerts/{alert_id}/resolve")
@limiter.limit("30/minute")
async def resolve_alert(request: Request, alert_id: int):
    """Resolve an alert."""
    result = mark_resolved(alert_id)
    if not result:
        raise HTTPException(404, "Alert not found")
    return result


@app.post("/alerts/resolve-all", dependencies=[Depends(get_api_key)])
@limiter.limit("10/minute")
async def resolve_all(request: Request, entry_id: Optional[int] = None):
    """Resolve all alerts for an entry or globally."""
    count = resolve_all_alerts(entry_id) if entry_id else resolve_all_alerts()
    return {"resolved": count}


@app.get("/alerts/summary", dependencies=[Depends(get_api_key)])
@limiter.limit("30/minute")
async def alert_summary(request: Request):
    """Get alert counts by severity."""
    _ensure_db()
    return get_alert_summary()


@app.get("/alerts/channels", dependencies=[Depends(get_api_key)])
@limiter.limit("30/minute")
async def get_alert_channels(request: Request):
    """Get configured alert channels (Slack, Teams, Telegram)."""
    from monitor.alerter import get_configured_channels
    return get_configured_channels()


@app.post("/alerts/channels/slack", dependencies=[Depends(require_scope(KeyScope.ADMIN))])
@limiter.limit("10/minute")
async def configure_slack(request: Request, webhook_url: str):
    """
    Configure Slack alerting.
    Requires ADMIN scope.
    """
    result = send_slack_alert(
        message="🔔 RedFlag Slack alerting configured successfully",
        severity="INFO",
        fields=[{"title": "Status", "value": "Connected"}],
    )
    if result.get("status") == "error" and "WEBHOOK_URL" in result.get("message", ""):
        raise HTTPException(400, {"error": "invalid_webhook", "message": result["message"]})
    # Persist the webhook URL to redflag_meta
    conn = sqlite3.connect(os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db"))
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE IF NOT EXISTS redflag_meta (key TEXT PRIMARY KEY, value TEXT)"
    )
    cur.execute(
        "INSERT OR REPLACE INTO redflag_meta (key, value) VALUES ('slack_webhook', ?)",
        (webhook_url[:500],),
    )
    conn.commit()
    conn.close()
    return {"status": "configured", "channel": "slack"}


@app.post("/alerts/channels/teams", dependencies=[Depends(require_scope(KeyScope.ADMIN))])
@limiter.limit("10/minute")
async def configure_teams(request: Request, webhook_url: str):
    """
    Configure Microsoft Teams alerting.
    Requires ADMIN scope.
    """
    result = send_teams_alert(
        message="🔔 RedFlag Teams alerting configured successfully",
        severity="INFO",
        facts=[{"title": "Status", "value": "Connected"}],
    )
    if result.get("status") == "error" and "WEBHOOK_URL" in result.get("message", ""):
        raise HTTPException(400, {"error": "invalid_webhook", "message": result["message"]})
    conn = sqlite3.connect(os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db"))
    cur = conn.cursor()
    cur.execute(
        "CREATE TABLE IF NOT EXISTS redflag_meta (key TEXT PRIMARY KEY, value TEXT)"
    )
    cur.execute(
        "INSERT OR REPLACE INTO redflag_meta (key, value) VALUES ('teams_webhook', ?)",
        (webhook_url[:500],),
    )
    conn.commit()
    conn.close()
    return {"status": "configured", "channel": "teams"}


# ── Triage ──────────────────────────────────────────────────────────────────
@app.post("/triage")
@limiter.limit("30/minute")
async def triage(request: Request, alert_type: str, severity: str, message: str, entry_id: int = 0):
    """Route an alert through the triage engine."""
    result = triage_alert(AlertType(alert_type), AlertSeverity(severity), entry_id, message)
    return result


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8020))
    uvicorn.run(app, host="0.0.0.0", port=port)

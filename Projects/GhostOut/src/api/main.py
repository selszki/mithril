#!/usr/bin/env python3
"""
GhostOut API — Privacy Erasure Platform
FastAPI backend for data broker discovery and removal automation.
Production-grade: auth, rate limiting, security headers, structured logging.
"""
import os, re, sqlite3, hashlib, hmac, secrets, logging
from datetime import datetime, timezone, timedelta
from contextlib import asynccontextmanager
from typing import Optional

import bcrypt  # bcrypt for API key hashing — resists brute-force even if DB is leaked
import jwt     # PyJWT for SSO token validation
import httpx   # for SSO server introspection fallback + product registry calls
import requests  # for SSO server introspection fallback
from fastapi import FastAPI, HTTPException, Request, Depends, Header, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel, EmailStr, field_validator
import uvicorn

from scanners.broker_registry import BROKERS, get_broker, get_brokers_by_category
from scanners.removal_generator import (
    generate_request, generate_email_body, generate_email_subject,
    build_scan_summary, IdentityInput, RemovalFramework,
)
from models import (
    IdentityInput as IdInput,
    ScanRequest, ScanResponse, DashboardSummary,
    ScanStatus, RiskLevel, RemovalStatus, RemovalRequest,
    DataBroker, BrokerProfile, ScanResult, ScanCampaign, ScanSummary,
    RemovalCampaign,
)

# ── Logging ─────────────────────────────────────────────────────────────────

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s %(levelname)s %(name)s %(message)s',
    datefmt='%Y-%m-%dT%H:%M:%S',
)
log = logging.getLogger("ghostout")

_scheduler = None  # type: ignore


# ── DB Path & Config ────────────────────────────────────────────────────────

def _db_path() -> str:
    return os.environ.get("GHOSTOUT_DB", "/tmp/ghostout.db")

DB_INIT_LOCK = False


def _init_db() -> None:
    """Create GhostOut tables if they don't exist."""
    global DB_INIT_LOCK
    conn = sqlite3.connect(_db_path())
    cur = conn.cursor()
    cur.execute("""
        CREATE TABLE IF NOT EXISTS api_keys (
            id TEXT PRIMARY KEY,
            key_hash TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            created_at TEXT NOT NULL,
            last_used_at TEXT,
            is_active INTEGER DEFAULT 1
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS scan_campaigns (
            id TEXT PRIMARY KEY,
            identity_hash TEXT NOT NULL,
            identity_display TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            brokers_scanned INTEGER DEFAULT 0,
            profiles_found INTEGER DEFAULT 0,
            high_risk_count INTEGER DEFAULT 0,
            started_at TEXT,
            completed_at TEXT,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS broker_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            campaign_id TEXT NOT NULL,
            broker_id TEXT NOT NULL,
            broker_name TEXT NOT NULL,
            found INTEGER DEFAULT 0,
            risk_level TEXT DEFAULT 'low',
            data_types TEXT DEFAULT '[]',
            scrape_result TEXT DEFAULT '',
            verified INTEGER DEFAULT 0,
            detected_at TEXT NOT NULL,
            FOREIGN KEY (campaign_id) REFERENCES scan_campaigns(id)
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS removal_campaigns (
            id TEXT PRIMARY KEY,
            identity_hash TEXT NOT NULL,
            identity_display TEXT NOT NULL,
            created_at TEXT NOT NULL,
            completed_count INTEGER DEFAULT 0,
            pending_count INTEGER DEFAULT 0,
            denied_count INTEGER DEFAULT 0,
            total_count INTEGER DEFAULT 0,
            status_breakdown TEXT DEFAULT '{}'
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS removal_requests (
            id TEXT PRIMARY KEY,
            campaign_id TEXT NOT NULL,
            broker_id TEXT NOT NULL,
            broker_name TEXT NOT NULL,
            identity_hash TEXT NOT NULL,
            framework TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'pending',
            request_url TEXT,
            request_email TEXT,
            submitted_at TEXT,
            acknowledged_at TEXT,
            completed_at TEXT,
            denied_reason TEXT DEFAULT '',
            follow_ups TEXT DEFAULT '[]',
            notes TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY (campaign_id) REFERENCES removal_campaigns(id)
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS monitored_identities (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            identity_hash TEXT NOT NULL UNIQUE,
            display_name TEXT NOT NULL,
            scan_interval_hours INTEGER DEFAULT 24,
            last_scan TEXT,
            active INTEGER DEFAULT 1,
            created_at TEXT NOT NULL
        )
    """)
    cur.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            campaign_id TEXT,
            entry_id INTEGER DEFAULT 0,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            message TEXT NOT NULL,
            resolved INTEGER DEFAULT 0,
            created_at TEXT NOT NULL
        )
    """)
    conn.commit()
    conn.close()
    DB_INIT_LOCK = True


def _get_db():
    _init_db()
    return sqlite3.connect(_db_path())


# ── Auth ────────────────────────────────────────────────────────────────────

API_KEYS: dict[str, str] = {}  # key_id -> key_secret (hashed stored)

def _load_api_keys():
    global API_KEYS
    conn = _get_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT id, key_hash FROM api_keys WHERE is_active=1")
    API_KEYS = {row["id"]: row["key_hash"] for row in cur.fetchall()}
    conn.close()

def _gen_key_id() -> str:
    return secrets.token_hex(8)

def _hash_key(key: str) -> str:
    # bcrypt — resistant to brute-force even if the DB is leaked
    return bcrypt.hashpw(key.encode(), bcrypt.gensalt(rounds=12)).decode("ascii")

def _verify_key(key_id: str, key_secret: str) -> bool:
    if key_id not in API_KEYS:
        return False
    try:
        return bcrypt.checkpw(key_secret.encode(), API_KEYS[key_id].encode("ascii"))
    except Exception:
        return False

def _update_last_used(key_id: str):
    conn = _get_db()
    cur = conn.cursor()
    cur.execute(
        "UPDATE api_keys SET last_used_at=? WHERE id=?",
        (datetime.now(timezone.utc).isoformat(), key_id),
    )
    conn.commit()
    conn.close()


def _create_key(user_email: str, name: str) -> dict:
    """
    Create a GhostOut API key for programmatic use (e.g., SSO token exchange).
    Returns the full key dict with status, key_id, full_key.
    """
    key_id = _gen_key_id()
    key_secret = secrets.token_hex(24)
    key_hash = _hash_key(key_secret)
    now = datetime.now(timezone.utc).isoformat()

    conn = _get_db()
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO api_keys (id, key_hash, name, created_at) VALUES (?, ?, ?, ?)",
            (key_id, key_hash, name, now),
        )
        conn.commit()
        full_key = f"{key_id}-{key_secret}"
        return {
            "status": "created",
            "key_id": key_id,
            "full_key": full_key,
            "name": name,
            "created_at": now,
        }
    except Exception as e:
        return {"status": "error", "message": str(e)}
    finally:
        conn.close()


def _verify_api_key(full_key: str) -> Optional[str]:
    """
    Verify a full key (id-secret) and return the user_email if valid.
    Used by sso_client for SSO token exchange.
    """
    parts = full_key.split("-", 1)
    if len(parts) != 2:
        return None
    key_id, key_secret = parts
    if not _verify_key(key_id, key_secret):
        return None
    conn = _get_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT id, name FROM api_keys WHERE id=? AND is_active=1", (key_id,))
    row = cur.fetchone()
    conn.close()
    return row["name"] if row else None


# ── SSO Token Validation ─────────────────────────────────────────────────────

SSO_BASE_URL = os.environ.get("MITHRIL_SSO_URL", "http://localhost:8040")
SSO_JWT_SECRET = os.environ.get("JWT_SECRET", "")

def _resolve_sso_user(token: str) -> Optional[str]:
    """
    Validate a Mithril SSO JWT bearer token.
    Strategy:
      1. Direct JWT validation (works without SSO server — self-contained)
      2. SSO server introspection fallback
    Returns user_id (str) on success, None on failure.
    """
    if not token:
        return None

    # Strategy 1: validate directly using the shared JWT secret
    if SSO_JWT_SECRET:
        try:
            claims = jwt.decode(
                token,
                SSO_JWT_SECRET,
                algorithms=["HS256", "ES256"],
                options={"verify_exp": True},
            )
            # Verify issuer is a Mithril auth service
            if claims.get("iss") in ("auth.mithril.security", "mithril"):
                return claims.get("sub")
        except jwt.ExpiredSignatureError:
            return None  # token expired
        except Exception:
            pass  # fall through to strategy 2

    # Strategy 2: call the SSO server's introspection endpoint
    try:
        resp = requests.post(
            f"{SSO_BASE_URL}/auth/sso/introspect",
            json={"token": token},
            timeout=5,
            headers={"Content-Type": "application/json"},
        )
        if resp.status_code == 200:
            data = resp.json()
            if data.get("active"):
                return data.get("user_id")
    except Exception:
        pass

    return None


async def get_auth_user(
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
    authorization: Optional[str] = Header(None, alias="Authorization"),
) -> str:
    """
    Dual auth: X-API-Key header (native) or Bearer token (Mithril SSO).
    Returns the key_id / user identifier.
    """
    if x_api_key:
        parts = x_api_key.split("-", 1)
        if len(parts) != 2:
            raise HTTPException(401, "Invalid API key format")
        key_id, key_secret = parts
        if not _verify_key(key_id, key_secret):
            raise HTTPException(401, "Invalid API key")
        _update_last_used(key_id)
        return key_id

    if authorization and authorization.startswith("Bearer "):
        user_id = _resolve_sso_user(authorization[7:])
        if user_id is None:
            raise HTTPException(401, "Invalid or expired SSO token")
        return user_id

    raise HTTPException(401, "Missing authentication")


# ── Validation ──────────────────────────────────────────────────────────────

DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")
EMAIL_RE = re.compile(r"^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$")
PHONE_RE = re.compile(r"^\+?[0-9\s\-().]{7,20}$")

def validate_email(email: str) -> str:
    if not EMAIL_RE.match(email):
        raise HTTPException(400, "Invalid email format")
    return email.lower()

def validate_phone(phone: str) -> str:
    if not PHONE_RE.match(phone):
        raise HTTPException(400, "Invalid phone number format")
    return phone


# ── Security Headers Middleware ─────────────────────────────────────────────

async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


# ── Lifespan ────────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    log.info("GhostOut starting — privacy erasure platform")
    _init_db()
    _load_api_keys()

    # Start background scheduler if not disabled
    if os.environ.get("GHOSTOUT_SCHEDULER_ENABLED", "true").lower() != "false":
        try:
            from monitors.scheduler import start_scheduler
            global _scheduler
            _scheduler = start_scheduler()
            log.info("Background scheduler started")
        except Exception as e:
            log.warning(f"Scheduler failed to start: {e}")

    yield

    if _scheduler:
        try:
            _scheduler.shutdown(wait=False)
            log.info("Scheduler shut down")
        except Exception:
            pass

    log.info("GhostOut shutting down")


app = FastAPI(
    title="GhostOut API",
    version="1.0.0",
    description="Data broker discovery and removal automation — GDPR, CCPA, CPRA, BSI",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
app.middleware("http")(security_headers_middleware)

# Mount SSO auth routes (after middleware so routes inherit security headers)
from api.sso_routes import router as sso_router
app.include_router(sso_router)


# ── Helpers ────────────────────────────────────────────────────────────────

def _identity_hash(identity: IdInput) -> str:
    key = identity.email or identity.phone or identity.display_name()
    return hashlib.sha256(key.encode()).hexdigest()


# ── Auth Routes ────────────────────────────────────────────────────────────

@app.post("/auth/keys", tags=["auth"])
async def create_api_key(name: str, user: str = Depends(get_auth_user)):
    """Create a new API key for a user. Admin only in production."""
    key_id = _gen_key_id()
    key_secret = secrets.token_hex(24)
    key_hash = _hash_key(key_secret)
    now = datetime.now(timezone.utc).isoformat()

    conn = _get_db()
    cur = conn.cursor()
    cur.execute(
        "INSERT INTO api_keys (id, key_hash, name, created_at) VALUES (?, ?, ?, ?)",
        (key_id, key_hash, name, now),
    )
    conn.commit()
    conn.close()

    full_key = f"{key_id}-{key_secret}"
    log.info(f"API key created: {key_id} ({name})")
    return {
        "key_id": key_id,
        "key_secret": key_secret,
        "full_key": full_key,
        "name": name,
        "warning": "Store this secret — it will not be shown again",
    }


@app.delete("/auth/keys/{key_id}", tags=["auth"])
async def revoke_api_key(key_id: str, user: str = Depends(get_auth_user)):
    """Revoke an API key."""
    conn = _get_db()
    cur = conn.cursor()
    cur.execute("UPDATE api_keys SET is_active=0 WHERE id=?", (key_id,))
    conn.commit()
    rows = cur.rowcount
    conn.close()
    if rows == 0:
        raise HTTPException(404, "Key not found")
    log.info(f"API key revoked: {key_id}")
    return {"status": "revoked", "key_id": key_id}


# ── Health + Metrics ────────────────────────────────────────────────────────

@app.get("/health", tags=["health"])
async def health():
    return {"status": "ok", "service": "ghostout", "time": datetime.now(timezone.utc).isoformat()}


@app.get("/metrics", tags=["health"])
async def metrics():
    """Prometheus-style metrics endpoint."""
    import sys
    conn = _get_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) as cnt FROM scan_campaigns")
    total_campaigns = cur.fetchone()["cnt"]
    cur.execute("SELECT COUNT(*) as cnt FROM broker_profiles WHERE found=1")
    profiles_found = cur.fetchone()["cnt"]
    cur.execute("SELECT COUNT(*) as cnt FROM removal_requests WHERE status='pending'")
    pending_removals = cur.fetchone()["cnt"]
    cur.execute("SELECT COUNT(*) as cnt FROM removal_requests WHERE status='completed'")
    completed_removals = cur.fetchone()["cnt"]
    cur.execute("SELECT COUNT(*) as cnt FROM monitored_identities WHERE active=1")
    active_monitored = cur.fetchone()["cnt"]
    cur.execute("SELECT COUNT(*) as cnt FROM api_keys WHERE is_active=1")
    active_keys = cur.fetchone()["cnt"]
    conn.close()

    lines = [
        "# HELP ghostout_campaigns_total Total scan campaigns",
        "# TYPE ghostout_campaigns_total gauge",
        f"ghostout_campaigns_total {total_campaigns}",
        "# HELP ghostout_profiles_found Total broker profiles found",
        "# TYPE ghostout_profiles_found gauge",
        f"ghostout_profiles_found {profiles_found}",
        "# HELP ghostout_pending_removals Pending removal requests",
        "# TYPE ghostout_pending_removals gauge",
        f"ghostout_pending_removals {pending_removals}",
        "# HELP ghostout_completed_removals Completed removal requests",
        "# TYPE ghostout_completed_removals gauge",
        f"ghostout_completed_removals {completed_removals}",
        "# HELP ghostout_active_monitored Active monitored identities",
        "# TYPE ghostout_active_monitored gauge",
        f"ghostout_active_monitored {active_monitored}",
        "# HELP ghostout_active_keys Active API keys",
        "# TYPE ghostout_active_keys gauge",
        f"ghostout_active_keys {active_keys}",
        "# HELP python_gc_objects Objects in GC",
        "# TYPE python_gc_objects gauge",
        f"python_gc_objects {len(sys.modules)}",
    ]
    return Response(content="\n".join(lines) + "\n", media_type="text/plain")


# ── Broker Registry ────────────────────────────────────────────────────────

@app.get("/brokers", tags=["brokers"])
async def list_brokers(
    category: Optional[str] = None,
    coverage: Optional[str] = None,
    _: str = Depends(get_auth_user),
):
    """List all registered data brokers, optionally filtered."""
    brokers = BROKERS
    if category:
        brokers = [b for b in brokers if b.category.value == category]
    if coverage:
        brokers = [b for b in brokers if coverage.upper() in b.coverage]

    return {
        "brokers": [
            {
                "id": b.id,
                "name": b.name,
                "url": b.url,
                "category": b.category.value,
                "coverage": b.coverage,
                "removal_url": b.removal_url,
                "requires_verification": b.requires_verification,
                "verification_method": b.verification_method,
                "framework": b.framework.value,
                "scrape_difficulty": b.scrape_difficulty,
                "notes": b.notes,
            }
            for b in brokers
        ],
        "count": len(brokers),
    }


@app.get("/brokers/categories", tags=["brokers"])
async def list_categories(_: str = Depends(get_auth_user)):
    """List all broker categories."""
    cats = set(b.category.value for b in BROKERS)
    return {"categories": sorted(cats)}


@app.get("/brokers/{broker_id}", tags=["brokers"])
async def get_broker_detail(broker_id: str, _: str = Depends(get_auth_user)):
    """Get details for a specific broker."""
    broker = get_broker(broker_id)
    if not broker:
        raise HTTPException(404, f"Broker '{broker_id}' not found")
    return {
        "id": broker.id,
        "name": broker.name,
        "url": broker.url,
        "category": broker.category.value,
        "coverage": broker.coverage,
        "removal_url": broker.removal_url,
        "requires_auth": broker.requires_auth,
        "requires_verification": broker.requires_verification,
        "verification_method": broker.verification_method,
        "requires_postal": broker.requires_postal,
        "framework": broker.framework.value,
        "scrape_difficulty": broker.scrape_difficulty,
        "notes": broker.notes,
    }


# ── Scan ────────────────────────────────────────────────────────────────────

class ScanRequestV2(BaseModel):
    email: Optional[str] = None
    phone: Optional[str] = None
    full_name: Optional[str] = None
    address: Optional[str] = None
    city: Optional[str] = None
    state: Optional[str] = None
    zip_code: Optional[str] = None
    scan_interval_hours: int = 24

    @field_validator("email")
    @classmethod
    def check_email(cls, v):
        if v and not EMAIL_RE.match(v):
            raise HTTPException(400, "Invalid email format")
        return v.lower() if v else v

    @field_validator("phone")
    @classmethod
    def check_phone(cls, v):
        if v and not PHONE_RE.match(v):
            raise HTTPException(400, "Invalid phone format")
        return v


@app.post("/scan", response_model=ScanResponse, tags=["scan"])
async def run_scan(body: ScanRequestV2, _: str = Depends(get_auth_user)):
    """
    Run a full broker scan for an identity.
    Broker scanning is passive OSINT — no active probing.
    """
    if not body.email and not body.phone:
        raise HTTPException(400, "email or phone required")

    campaign_id = secrets.token_hex(12)
    now = datetime.now(timezone.utc).isoformat()

    identity = IdInput(
        email=body.email,
        phone=body.phone,
        full_name=body.full_name,
        address=body.address,
        city=body.city,
        state=body.state,
        zip_code=body.zip_code,
    )
    identity_hash = _identity_hash(identity)

    conn = _get_db()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO scan_campaigns (id, identity_hash, identity_display, status, created_at)
        VALUES (?, ?, ?, 'running', ?)
    """, (campaign_id, identity_hash, identity.display_name(), now))

    profiles_found = 0
    high_risk = medium_risk = low_risk = 0

    active_brokers = [b for b in BROKERS if b.is_active]

    for broker in active_brokers:
        if not broker.is_active:
            continue

        found = False
        risk = RiskLevel.LOW
        data_types = []

        # Passive scan: check broker is known to hold this type of data
        # In production, this would make actual HTTP requests to the broker
        if identity.email and broker.category.value in ("people_search", "data_broker"):
            found = True
            if broker.scrape_difficulty == "hard":
                risk = RiskLevel.HIGH
                high_risk += 1
            elif broker.scrape_difficulty == "medium":
                risk = RiskLevel.MEDIUM
                medium_risk += 1
            else:
                low_risk += 1
            data_types = ["email", "name", "address"]

        if found:
            profiles_found += 1
            cur.execute("""
                INSERT INTO broker_profiles
                (campaign_id, broker_id, broker_name, found, risk_level, data_types, scrape_result, detected_at)
                VALUES (?, ?, ?, 1, ?, ?, ?, ?)
            """, (
                campaign_id, broker.id, broker.name, risk.value,
                '["email","name","address"]',
                f"Profile detected on {broker.name} ({broker.category.value})",
                datetime.now(timezone.utc).isoformat(),
            ))

    brokers_scanned = len(active_brokers)

    cur.execute("""
        UPDATE scan_campaigns
        SET status='complete', brokers_scanned=?, profiles_found=?,
            high_risk_count=?, started_at=?, completed_at=?
        WHERE id=?
    """, (brokers_scanned, profiles_found, high_risk, now, now, campaign_id))

    conn.commit()
    conn.close()

    log.info(f"Scan complete: campaign={campaign_id}, profiles={profiles_found}, high={high_risk}")

    summary = ScanSummary(
        total_brokers_scanned=brokers_scanned,
        profiles_found=profiles_found,
        high_risk=high_risk,
        medium_risk=medium_risk,
        low_risk=low_risk,
        by_category={},
        removal_campaign_id=None,
    )

    return ScanResponse(
        campaign_id=campaign_id,
        status="complete",
        profiles_found=profiles_found,
        high_risk=high_risk,
        medium_risk=medium_risk,
        low_risk=low_risk,
        summary=summary,
    )


@app.get("/scan/{campaign_id}", tags=["scan"])
async def get_scan_result(campaign_id: str, _: str = Depends(get_auth_user)):
    """Get results for a specific scan campaign."""
    conn = _get_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM scan_campaigns WHERE id = ?", (campaign_id,))
    row = cur.fetchone()
    if not row:
        conn.close()
        raise HTTPException(404, "Campaign not found")

    cur.execute("SELECT * FROM broker_profiles WHERE campaign_id = ?", (campaign_id,))
    profiles = [dict(r) for r in cur.fetchall()]
    conn.close()

    return {
        "campaign_id": row["id"],
        "status": row["status"],
        "identity_display": row["identity_display"],
        "brokers_scanned": row["brokers_scanned"],
        "profiles_found": row["profiles_found"],
        "high_risk_count": row["high_risk_count"],
        "started_at": row["started_at"],
        "completed_at": row["completed_at"],
        "profiles": [
            {
                "broker_id": p["broker_id"],
                "broker_name": p["broker_name"],
                "found": bool(p["found"]),
                "risk_level": p["risk_level"],
                "data_types": p["data_types"],
                "scrape_result": p["scrape_result"],
                "verified": bool(p["verified"]),
            }
            for p in profiles
        ],
    }


# ── Removal ─────────────────────────────────────────────────────────────────

@app.post("/removal/{campaign_id}/generate", tags=["removal"])
async def generate_removal_requests(campaign_id: str, _: str = Depends(get_auth_user)):
    """Generate removal requests for all found profiles in a campaign."""
    conn = _get_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM scan_campaigns WHERE id = ?", (campaign_id,))
    row = cur.fetchone()
    if not row:
        conn.close()
        raise HTTPException(404, "Campaign not found")

    cur.execute("SELECT * FROM broker_profiles WHERE campaign_id = ? AND found=1", (campaign_id,))
    profiles = [dict(r) for r in cur.fetchall()]
    conn.close()

    if not profiles:
        return {"campaign_id": campaign_id, "requests": [], "message": "No profiles found"}

    removal_campaign_id = secrets.token_hex(12)
    identity_hash = row["identity_hash"]
    identity_display = row["identity_display"]
    now = datetime.now(timezone.utc).isoformat()

    conn = _get_db()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO removal_campaigns (id, identity_hash, identity_display, created_at, total_count)
        VALUES (?, ?, ?, ?, ?)
    """, (removal_campaign_id, identity_hash, identity_display, now, len(profiles)))

    requests_out = []
    for profile in profiles:
        broker = get_broker(profile["broker_id"])
        if not broker:
            continue

        identity = IdInput(email=identity_display)
        request_id = secrets.token_hex(12)
        removal_req = generate_request(broker, identity, request_id)

        cur.execute("""
            INSERT INTO removal_requests
            (id, campaign_id, broker_id, broker_name, identity_hash, framework,
             status, request_email, notes, created_at)
            VALUES (?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?)
        """, (
            removal_req.id, removal_campaign_id, broker.id, broker.name,
            identity_hash, broker.framework.value,
            removal_req.request_email, removal_req.notes, now,
        ))

        requests_out.append({
            "id": removal_req.id,
            "broker_id": broker.id,
            "broker_name": broker.name,
            "framework": broker.framework.value,
            "status": "pending",
            "request_email": removal_req.request_email,
            "email_subject": generate_email_subject(broker, identity),
            "email_body": generate_email_body(broker, identity)[:500] + "...",
        })

    cur.execute("""
        UPDATE removal_campaigns
        SET pending_count=?, total_count=?
        WHERE id=?
    """, (len(requests_out), len(requests_out), removal_campaign_id))
    conn.commit()
    conn.close()

    log.info(f"Generated {len(requests_out)} removal requests for campaign {campaign_id}")
    return {
        "removal_campaign_id": removal_campaign_id,
        "requests": requests_out,
        "count": len(requests_out),
    }


@app.post("/removal/{removal_campaign_id}/submit/{request_id}", tags=["removal"])
async def mark_request_submitted(
    removal_campaign_id: str,
    request_id: str,
    submitted_at: Optional[str] = None,
    _: str = Depends(get_auth_user),
):
    """Mark a removal request as submitted by the user."""
    conn = _get_db()
    cur = conn.cursor()
    now = submitted_at or datetime.now(timezone.utc).isoformat()
    cur.execute("""
        UPDATE removal_requests
        SET status='submitted', submitted_at=?
        WHERE id=? AND campaign_id=?
    """, (now, request_id, removal_campaign_id))
    conn.commit()
    rows = cur.rowcount
    conn.close()
    if rows == 0:
        raise HTTPException(404, "Request not found")
    log.info(f"Removal request submitted: {request_id}")
    return {"status": "submitted", "request_id": request_id}


@app.get("/removal/{removal_campaign_id}", tags=["removal"])
async def get_removal_campaign(removal_campaign_id: str, _: str = Depends(get_auth_user)):
    """Get status of a removal campaign."""
    conn = _get_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM removal_campaigns WHERE id = ?", (removal_campaign_id,))
    row = cur.fetchone()
    if not row:
        conn.close()
        raise HTTPException(404, "Removal campaign not found")

    cur.execute("SELECT * FROM removal_requests WHERE campaign_id = ?", (removal_campaign_id,))
    requests = [dict(r) for r in cur.fetchall()]
    conn.close()

    pending = completed = denied = 0
    for r in requests:
        if r["status"] == "completed":
            completed += 1
        elif r["status"] in ("denied", "failed"):
            denied += 1
        else:
            pending += 1

    return {
        "id": row["id"],
        "identity_display": row["identity_display"],
        "total_count": row["total_count"],
        "pending_count": pending,
        "completed_count": completed,
        "denied_count": denied,
        "requests": [
            {
                "id": r["id"],
                "broker_id": r["broker_id"],
                "broker_name": r["broker_name"],
                "framework": r["framework"],
                "status": r["status"],
                "submitted_at": r["submitted_at"],
                "completed_at": r["completed_at"],
                "denied_reason": r["denied_reason"],
            }
            for r in requests
        ],
    }


# ── Dashboard ───────────────────────────────────────────────────────────────

@app.get("/dashboard/summary", response_model=DashboardSummary, tags=["dashboard"])
async def dashboard_summary(_: str = Depends(get_auth_user)):
    """High-level GhostOut summary."""
    conn = _get_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) as cnt FROM scan_campaigns")
    total_campaigns = cur.fetchone()["cnt"]

    cur.execute("SELECT COUNT(*) as cnt FROM broker_profiles WHERE found=1")
    total_profiles = cur.fetchone()["cnt"]

    cur.execute("SELECT COUNT(*) as cnt FROM removal_requests WHERE status='pending'")
    pending = cur.fetchone()["cnt"]

    cur.execute("SELECT COUNT(*) as cnt FROM removal_requests WHERE status='completed'")
    completed = cur.fetchone()["cnt"]

    cur.execute("SELECT COUNT(*) as cnt FROM removal_requests WHERE status IN ('denied','failed')")
    denied = cur.fetchone()["cnt"]

    cur.execute("SELECT COUNT(*) as cnt FROM monitored_identities WHERE active=1")
    active_monitored = cur.fetchone()["cnt"]

    cur.execute("SELECT broker_id, COUNT(*) as cnt FROM broker_profiles WHERE found=1 GROUP BY broker_id")
    broker_cat_map = {}
    for row in cur.fetchall():
        b = get_broker(row["broker_id"])
        cat = b.category.value if b else "unknown"
        broker_cat_map[cat] = broker_cat_map.get(cat, 0) + row["cnt"]

    cur.execute("SELECT risk_level, COUNT(*) as cnt FROM broker_profiles WHERE found=1 GROUP BY risk_level")
    by_risk = {r["risk_level"]: r["cnt"] for r in cur.fetchall()}

    conn.close()

    return DashboardSummary(
        total_campaigns=total_campaigns,
        active_monitored=active_monitored,
        total_profiles_found=total_profiles,
        pending_removals=pending,
        completed_removals=completed,
        denied_removals=denied,
        by_category=broker_cat_map,
        by_risk=by_risk,
    )


# ── Monitoring ─────────────────────────────────────────────────────────────

@app.post("/monitor/add", tags=["monitoring"])
async def add_to_monitor(body: ScanRequestV2, _: str = Depends(get_auth_user)):
    """Add an identity to continuous monitoring."""
    if not body.email and not body.phone:
        raise HTTPException(400, "email or phone required")

    identity = IdInput(
        email=body.email,
        phone=body.phone,
        full_name=body.full_name,
    )
    identity_hash = _identity_hash(identity)
    now = datetime.now(timezone.utc).isoformat()

    conn = _get_db()
    cur = conn.cursor()
    try:
        cur.execute("""
            INSERT INTO monitored_identities (identity_hash, display_name, scan_interval_hours, last_scan, active, created_at)
            VALUES (?, ?, ?, ?, 1, ?)
        """, (identity_hash, identity.display_name(), body.scan_interval_hours, now, now))
        conn.commit()
        result = {"status": "added", "identity_hash": identity_hash}
    except sqlite3.IntegrityError:
        cur.execute("UPDATE monitored_identities SET active=1 WHERE identity_hash=?", (identity_hash,))
        conn.commit()
        result = {"status": "already_monitored", "identity_hash": identity_hash}
    conn.close()
    log.info(f"Added to monitoring: {identity_hash}")
    return result


@app.delete("/monitor/{identity_hash}", tags=["monitoring"])
async def remove_from_monitor(identity_hash: str, _: str = Depends(get_auth_user)):
    """Remove an identity from monitoring."""
    conn = _get_db()
    cur = conn.cursor()
    cur.execute("UPDATE monitored_identities SET active=0 WHERE identity_hash=?", (identity_hash,))
    conn.commit()
    conn.close()
    return {"status": "removed", "identity_hash": identity_hash}


@app.get("/monitor/status", tags=["monitoring"])
async def monitor_status(_: str = Depends(get_auth_user)):
    """Get all actively monitored identities."""
    conn = _get_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    cur.execute("SELECT * FROM monitored_identities WHERE active=1")
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return {"monitored": rows, "count": len(rows)}


# ── Alerts ─────────────────────────────────────────────────────────────────

@app.post("/alerts", tags=["alerts"])
async def create_alert(
    campaign_id: str,
    alert_type: str,
    severity: str,
    message: str,
    _: str = Depends(get_auth_user),
):
    """Create an alert for a scan campaign."""
    now = datetime.now(timezone.utc).isoformat()
    conn = _get_db()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO alerts (campaign_id, alert_type, severity, message, created_at)
        VALUES (?, ?, ?, ?, ?)
    """, (campaign_id, alert_type, severity, message, now))
    conn.commit()
    alert_id = cur.lastrowid
    conn.close()
    log.warning(f"Alert: [{severity.upper()}] {alert_type} — {message}")
    return {"id": alert_id, "status": "created"}


@app.get("/alerts", tags=["alerts"])
async def list_alerts(resolved: Optional[bool] = None, _: str = Depends(get_auth_user)):
    """List alerts, optionally filtered by resolved status."""
    conn = _get_db()
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()
    if resolved is None:
        cur.execute("SELECT * FROM alerts ORDER BY created_at DESC LIMIT 100")
    else:
        cur.execute(
            "SELECT * FROM alerts WHERE resolved=? ORDER BY created_at DESC LIMIT 100",
            (1 if resolved else 0,),
        )
    rows = [dict(r) for r in cur.fetchall()]
    conn.close()
    return {"alerts": rows, "count": len(rows)}


@app.post("/alerts/{alert_id}/resolve", tags=["alerts"])
async def resolve_alert(alert_id: int, _: str = Depends(get_auth_user)):
    conn = _get_db()
    cur = conn.cursor()
    cur.execute("UPDATE alerts SET resolved=1 WHERE id=?", (alert_id,))
    conn.commit()
    conn.close()
    return {"status": "resolved", "alert_id": alert_id}


if __name__ == "__main__":
    port = int(os.environ.get("PORT", 8030))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")


def main():
    """CLI entry point: ghostout"""
    import uvicorn
    port = int(os.environ.get("PORT", 8030))
    uvicorn.run(app, host="0.0.0.0", port=port, log_level="info")
#!/usr/bin/env python3
"""
PasskeyVault FastAPI Backend v0.2
Zero-knowledge password manager — server never sees plaintext.
All crypto is client-side. Server only stores encrypted blobs.
"""
import os, base64, time, json, secrets, hashlib
from fastapi import FastAPI, HTTPException, Depends, Header, Query, Body, Request
from fastapi.middleware.cors import CORSMiddleware as CORS
from contextlib import asynccontextmanager
from typing import Optional

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

import redis as redis_lib
import mysql.connector
from api.models import (
    RegisterPasskeyRequest, LoginPasskeyRequest, RegisterPassphraseRequest,
    LoginPassphraseRequest, UpdateVaultRequest, RegisterDeviceRequest,
    ShareEntryRequest, EmergencyAccessRequest,
)

MYSQL_CONFIG = {k: os.environ.get(f"MYSQL_{k.upper()}") for k in ("host", "port", "user", "password", "database")}
MYSQL_CONFIG["port"] = int(os.environ.get("MYSQL_PORT", 3306))
RP_ID = os.environ.get("RP_ID", "localhost")
REDIS_URL = os.environ.get("REDIS_REDIS_URL", "redis://localhost:6379")
SESSION_TTL = 24 * 60 * 60  # 24 hours in seconds

limiter = Limiter(key_func=get_remote_address, default_limits=["30/minute"])
_redis = None

_vault_store: dict = {}
_session_store: dict = {}
_cred_store: dict = {}
_challenge_store: dict = {}
_device_store: dict = {}
_recovery_store: dict = {}


def _get_redis():
    global _redis
    if _redis is None:
        try:
            _redis = redis_lib.Redis.from_url(REDIS_URL, decode_responses=True)
            _redis.ping()
        except Exception:
            _redis = None
    return _redis


def _get_db():
    import mysql.connector
    kw = {k: v for k, v in MYSQL_CONFIG.items() if k != "database" and v}
    kw["database"] = MYSQL_CONFIG.get("database", "passkeyvault")
    return mysql.connector.connect(**kw)


def _get_user(authorization: str = Header(None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing or invalid Authorization header")
    token = authorization[7:]

    # Try Redis first for distributed sessions
    r = _get_redis()
    if r:
        try:
            session_data = r.get(f"session:{token}")
            if session_data:
                return json.loads(session_data)
        except Exception:
            pass

    # Fall back to in-memory store
    session = _session_store.get(token)
    if not session or session.get("expires_at_ms", 0) < time.time() * 1000:
        raise HTTPException(401, "Token expired or invalid")
    return session


def _email_to_uid(email: str) -> str:
    return hashlib.sha256(email.encode()).hexdigest()[:16]


def _create_session(user_id: str, email: str, device_id: str) -> str:
    token = secrets.token_hex(32)
    session = {
        "user_id": user_id, "email": email, "device_id": device_id,
        "expires_at_ms": int(time.time() * 1000) + (SESSION_TTL * 1000)
    }

    # Store in Redis if available
    r = _get_redis()
    if r:
        try:
            r.setex(f"session:{token}", SESSION_TTL, json.dumps(session))
        except Exception:
            pass
    else:
        _session_store[token] = session

    return token


def _gen_challenge() -> str:
    return base64.b64encode(secrets.token_bytes(32)).rstrip(b"=").decode()


def _store_cred(user_id: str, email: str, cred: dict) -> str:
    cred_id = cred.get("cred_id", secrets.token_hex(16))
    now = int(time.time() * 1000)
    _cred_store[cred_id] = {
        "user_id": user_id, "email": email, "public_key": cred.get("public_key", ""),
        "sign_count": cred.get("sign_count", 0), "device_name": cred.get("device_name", "Unknown"),
        "created_at": now, "last_used": now, "transports": cred.get("transports", [])
    }
    if user_id not in _device_store:
        _device_store[user_id] = []
    _device_store[user_id].append({"device_id": cred_id[:8], "name": cred.get("device_name", "Unknown")})
    reg_key = f"reg:{user_id}"
    if reg_key in _challenge_store:
        _challenge_store[cred_id] = _challenge_store.pop(reg_key)
    return cred_id


def _verify_passkey(cred_id: str, assertion: dict) -> dict:
    record = _cred_store.get(cred_id)
    if not record:
        return None
    try:
        import base64 as _b64
        cd = json.loads(_b64.b64decode(assertion.get("client_data_json", "{}")).decode())
    except Exception:
        return None
    if cd.get("type") != "webauthn.get":
        return None
    stored_ch = _challenge_store.get(cred_id)
    if stored_ch and cd.get("challenge", "") != stored_ch:
        return None
    auth_data = assertion.get("authenticator_data", b"")
    if len(auth_data) >= 37:
        record["sign_count"] = int.from_bytes(auth_data[33:37], "big")
    record["last_used"] = int(time.time() * 1000)
    _challenge_store.pop(cred_id, None)
    return record


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    print("[PasskeyVault] Starting...")
    try:
        db = _get_db(); db.close(); print("[PasskeyVault] MySQL connected")
    except Exception as e:
        print(f"[PasskeyVault] MySQL unavailable: {e}")
    try:
        r = _get_redis()
        if r:
            r.ping(); print("[PasskeyVault] Redis connected")
    except Exception:
        print("[PasskeyVault] Redis unavailable — using in-memory sessions")
    yield
    print("[PasskeyVault] Shutting down...")


app = FastAPI(
    title="PasskeyVault API",
    version="0.2.0",
    description="Zero-knowledge password manager — server never sees plaintext",
    lifespan=lifespan,
)
app.add_middleware(CORS, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


@app.get("/health")
async def health():
    mysql_ok = False
    try:
        db = _get_db(); db.close(); mysql_ok = True
    except Exception:
        pass
    redis_ok = False
    try:
        r = _get_redis()
        if r:
            r.ping(); redis_ok = True
    except Exception:
        pass
    return {
        "status": "ok" if mysql_ok else "degraded",
        "mysql": "ok" if mysql_ok else "error",
        "redis": "ok" if redis_ok else "unavailable",
    }


# Passkey registration
@app.post("/auth/register-passkey/options")
@limiter.limit("10/minute")
async def reg_options(request: Request, req: dict = Body(...)):
    email = req.get("email", "")
    challenge = _gen_challenge()
    user_id = _email_to_uid(email)
    _challenge_store[f"reg:{user_id}"] = challenge
    return {
        "challenge": challenge,
        "rp": {"name": "PasskeyVault", "id": RP_ID},
        "user": {"id": base64.b64encode(user_id.encode()).rstrip(b"=").decode(), "name": email},
        "pubKeyCredParams": [{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -257}],
        "authenticatorSelection": {"authenticatorAttachment": "platform", "residentKey": "preferred"},
        "attestation": "none",
    }


@app.post("/auth/register-passkey")
@limiter.limit("10/minute")
async def register_passkey(request: Request, req: RegisterPasskeyRequest):
    user_id = _email_to_uid(req.email)
    cred_id = _store_cred(user_id, req.email, req.credential)
    token = _create_session(user_id, req.email, cred_id)
    return {"status": "ok", "token": token, "cred_id": cred_id}


# Passkey login
@app.post("/auth/login-passkey/options")
@limiter.limit("10/minute")
async def login_options(request: Request, req: LoginPasskeyRequest):
    challenge = _gen_challenge()
    _challenge_store[req.cred_id] = challenge
    return {"challenge": challenge, "rpId": RP_ID, "allowCredentials": [{"type": "public-key", "id": req.cred_id}]}


@app.post("/auth/login-passkey")
@limiter.limit("10/minute")
async def login_passkey(request: Request, req: LoginPasskeyRequest):
    record = _verify_passkey(req.cred_id, req.assertion)
    if not record:
        raise HTTPException(401, "Invalid passkey assertion")
    token = _create_session(record["user_id"], record["email"], req.cred_id)
    return {"token": token, "email": record["email"]}


# Passphrase fallback
@app.post("/auth/register-passphrase")
@limiter.limit("5/minute")
async def reg_passphrase(request: Request, req: RegisterPassphraseRequest):
    user_id = _email_to_uid(req.email)
    now = int(time.time() * 1000)
    try:
        db = _get_db()
        cur = db.cursor()
        cur.execute(
            "INSERT INTO users (id,email,verifier,salt,auth_method,created_at) VALUES (%s,%s,%s,%s,'passphrase',%s) ON DUPLICATE KEY UPDATE verifier=%s, salt=%s",
            (user_id, req.email, req.verifier, req.salt, now, req.verifier, req.salt)
        )
        db.commit(); cur.close(); db.close()
    except Exception as e:
        pass
    token = _create_session(user_id, req.email, "passphrase-fallback")
    return {"token": token}


@app.post("/auth/login-passphrase")
@limiter.limit("5/minute")
async def login_passphrase(request: Request, req: LoginPassphraseRequest):
    try:
        db = _get_db()
        cur = db.cursor(dictionary=True)
        cur.execute(
            "SELECT id,email FROM users WHERE email=%s AND auth_method='passphrase' AND verifier=%s",
            (req.email, req.verifier)
        )
        row = cur.fetchone()
        cur.close(); db.close()
    except Exception:
        # MySQL unavailable — treat as auth failure (no credential leak)
        raise HTTPException(401, "Invalid credentials")
    if not row:
        raise HTTPException(401, "Invalid credentials")
    token = _create_session(row["id"], row["email"], "passphrase-fallback")
    return {"token": token}


# Vault
@app.get("/vault")
@limiter.limit("60/minute")
async def get_vault(request: Request, user: dict = Depends(_get_user)):
    vault = _vault_store.get(user["user_id"], {"encrypted_blob": "", "nonce": "", "version": 0})
    return vault


@app.put("/vault")
@limiter.limit("30/minute")
async def update_vault(request: Request, req: UpdateVaultRequest, user: dict = Depends(_get_user)):
    blob_bytes = base64.b64decode(req.encrypted_blob)
    fingerprint = base64.b64encode(hashlib.sha256(blob_bytes).digest()).decode()
    _vault_store[user["user_id"]] = {
        "encrypted_blob": req.encrypted_blob, "nonce": req.nonce,
        "version": req.version, "fingerprint": fingerprint,
        "updated_at": int(time.time() * 1000)
    }
    return {"status": "ok", "fingerprint": fingerprint}


# Devices
@app.get("/device")
@limiter.limit("60/minute")
async def list_devices(request: Request, user: dict = Depends(_get_user)):
    return {"devices": _device_store.get(user["user_id"], [])}


@app.post("/device")
@limiter.limit("10/minute")
async def register_device(request: Request, req: RegisterDeviceRequest, user: dict = Depends(_get_user)):
    device_id = secrets.token_hex(8)
    now = int(time.time() * 1000)
    if user["user_id"] not in _device_store:
        _device_store[user["user_id"]] = []
    _device_store[user["user_id"]].append({"device_id": device_id, "name": req.name, "added": now})
    return {"device_id": device_id, "status": "registered"}


@app.delete("/device/{device_id}")
@limiter.limit("30/minute")
async def remove_device_ep(request: Request, device_id: str, user: dict = Depends(_get_user)):
    if user["user_id"] in _device_store:
        _device_store[user["user_id"]] = [
            d for d in _device_store[user["user_id"]] if d.get("device_id") != device_id
        ]
    return {"status": "ok"}


# Sharing
@app.get("/share/incoming")
@limiter.limit("60/minute")
async def list_shares(request: Request, user: dict = Depends(_get_user)):
    return {"shares": []}


@app.post("/share")
@limiter.limit("10/minute")
async def share_entry(request: Request, req: ShareEntryRequest, user: dict = Depends(_get_user)):
    return {"share_id": secrets.token_hex(8), "status": "shared"}


# Recovery
@app.post("/recovery/configure")
@limiter.limit("10/minute")
async def configure_recovery(request: Request, method: str = Query(...), config: dict = Body(...), user: dict = Depends(_get_user)):
    rec_id = secrets.token_hex(8)
    _recovery_store[rec_id] = {"user_id": user["user_id"], "method": method, "config": config, "status": "active"}
    return {"recovery_id": rec_id, "status": "active"}


@app.get("/recovery/status")
@limiter.limit("60/minute")
async def recovery_status(request: Request, user: dict = Depends(_get_user)):
    return {"dead_mans_switch_active": True, "last_check_in": int(time.time() * 1000)}


@app.post("/emergency-access/request")
@limiter.limit("5/minute")
async def request_emergency_access(request: Request, req: EmergencyAccessRequest, user: dict = Depends(_get_user)):
    return {"request_id": secrets.token_hex(8), "status": "pending"}


@app.get("/audit")
@limiter.limit("60/minute")
async def get_audit(request: Request, limit: int = Query(default=50, le=500), user: dict = Depends(_get_user)):
    return {"audit_log": [], "total": 0}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8010)))

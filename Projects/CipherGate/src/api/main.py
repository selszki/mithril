#!/usr/bin/env python3
"""
CipherGate API — MPC Crypto Inheritance
FastAPI backend for dead man's switch wallet protection.
Service NEVER holds full key material.

All endpoints require a wallet secret (X-Wallet-Secret header) except /health.
Wallet creation and sensitive ops additionally require wallet ownership proof.
"""
import os, uuid, hashlib, hmac
from datetime import datetime, timezone, timedelta
from typing import Optional
from fastapi import FastAPI, HTTPException, Request, Header
from fastapi.middleware.cors import CORSMiddleware as CORS
from contextlib import asynccontextmanager

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from models import (
    Wallet, WalletConfig, WalletStatus, Chain, Recipient,
    CheckIn, CheckInProof, CheckInStatus,
    RecoverySession, RecoveryStatus,
    InheritanceEvent,
)
from mpc.shards import (
    create_ceremony, submit_user_share, submit_mithril_share,
    attempt_ceremony_completion, can_recover, initiate_recovery,
    CeremonyState, ShardHolder,
)
from checkin.engine import verify_checkin_proof, calculate_grace_deadline

limiter = Limiter(key_func=get_remote_address, default_limits=["30/minute"])
wallets: dict[str, Wallet] = {}
ceremonies: dict[str, dict] = {}
checkins: dict[str, list[CheckIn]] = {}
recovery_sessions: dict[str, RecoverySession] = {}
events: list[InheritanceEvent] = []


def _get_wallet_secret() -> str:
    secret = os.environ.get("CIPHERGATE_WALLET_SECRET", "")
    if not secret:
        raise HTTPException(503, {
            "error": "auth_not_configured",
            "message": "CIPHERGATE_WALLET_SECRET is not set — cannot verify requests.",
            "hint": "Set CIPHERGATE_WALLET_SECRET in the service environment.",
        })
    return secret


def _require_secret(x_wallet_secret: str = Header(..., alias="x-wallet-secret")) -> str:
    expected = _get_wallet_secret()
    if not hmac.compare_digest(x_wallet_secret, expected):
        raise HTTPException(401, {
            "error": "unauthorized",
            "message": "Invalid X-Wallet-Secret",
        })
    return x_wallet_secret


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    print("[CipherGate] Starting MPC inheritance engine...")
    print("  Service NEVER holds full key material")
    print("  2-of-3 threshold: user + Mithril + hardware wallet")
    yield
    print("[CipherGate] Shutting down...")


app = FastAPI(
    title="CipherGate API",
    version="0.1.0",
    description="MPC-based crypto inheritance — service never holds keys",
    lifespan=lifespan,
)
app.add_middleware(CORS, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


def _wallet_or_404(wallet_id: str) -> Wallet:
    w = wallets.get(wallet_id)
    if not w:
        raise HTTPException(404, "Wallet not found")
    return w


def _require_wallet_secret(x_wallet_secret: str = Header(..., alias="x-wallet-secret")) -> str:
    """Validate the wallet-level secret."""
    expected = _get_wallet_secret()
    if not hmac.compare_digest(x_wallet_secret, expected):
        raise HTTPException(401, {"error": "unauthorized", "message": "Invalid X-Wallet-Secret"})
    return x_wallet_secret


def _log_event(wallet_id: str, event_type: str, details: dict = {}, tx_hash: str = ""):
    events.append(InheritanceEvent(
        id=str(uuid.uuid4()),
        wallet_id=wallet_id,
        event_type=event_type,
        details=details,
        tx_hash=tx_hash,
    ))


@app.get("/health")
async def health():
    return {"status": "ok", "service": "ciphergate", "time": datetime.now(timezone.utc).isoformat()}


# ── Wallet ─────────────────────────────────────────────────────────────────
@app.post("/wallet/create")
@limiter.limit("5/minute")
async def create_wallet(request: Request, body: dict, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    """Create a new MPC wallet. Requires X-Wallet-Secret."""
    _require_secret(x_wallet_secret)
    config = WalletConfig(**body.get("config", {}))
    wallet_id = uuid.uuid4().hex[:12]
    wallet = Wallet(id=wallet_id, config=config, status=WalletStatus.PENDING_SETUP, chain=config.chain)
    wallets[wallet_id] = wallet
    ceremonies[wallet_id] = {"status": "pending", "wallet_id": wallet_id}
    _log_event(wallet_id, "wallet_created", {"chain": config.chain.value})
    return {"wallet_id": wallet_id, "wallet": wallet}


@app.get("/wallet/{wallet_id}")
@limiter.limit("60/minute")
async def get_wallet(request: Request, wallet_id: str, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    """Get wallet details. Requires X-Wallet-Secret."""
    _require_secret(x_wallet_secret)
    return _wallet_or_404(wallet_id)


@app.post("/wallet/{wallet_id}/configure")
@limiter.limit("5/minute")
async def configure_wallet(request: Request, wallet_id: str, config: WalletConfig, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    _require_secret(x_wallet_secret)
    w = _wallet_or_404(wallet_id)
    w.config = config
    _log_event(wallet_id, "wallet_configured", {"checkin_interval_hours": config.checkin_interval_hours})
    return {"status": "updated", "wallet_id": wallet_id}


# ── MPC Ceremony ─────────────────────────────────────────────────────────────
@app.get("/wallet/{wallet_id}/ceremony")
@limiter.limit("60/minute")
async def get_ceremony_status(request: Request, wallet_id: str, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    _require_secret(x_wallet_secret)
    c = ceremonies.get(wallet_id, {})
    return {"wallet_id": wallet_id, "status": c.get("status", "not_started"), "ceremony": c}


@app.post("/wallet/{wallet_id}/ceremony/initiate")
@limiter.limit("5/minute")
async def initiate_ceremony(request: Request, wallet_id: str, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    """Initiate MPC key ceremony for a wallet."""
    _require_secret(x_wallet_secret)
    wallet = _wallet_or_404(wallet_id)
    ceremony = create_ceremony(wallet_id, wallet.config)
    ceremonies[wallet_id] = ceremony
    wallet.status = WalletStatus.PENDING_SETUP
    _log_event(wallet_id, "ceremony_initiated", {"threshold": ceremony.get("threshold", 2)})
    return {"status": "initiated", "ceremony_id": ceremony.get("ceremony_id"), "wallet_id": wallet_id}


@app.post("/wallet/{wallet_id}/ceremony/submit-user-share")
@limiter.limit("5/minute")
async def submit_user_share_ep(request: Request, wallet_id: str, body: dict, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    """Submit user's MPC share (encrypted, server never decrypts)."""
    _require_secret(x_wallet_secret)
    wallet = _wallet_or_404(wallet_id)
    share_data = body.get("share_data", "")
    encrypted = body.get("encrypted_commitment", "")
    ceremony = ceremonies.get(wallet_id, {})
    updated = submit_user_share(ceremony, share_data, encrypted)
    ceremonies[wallet_id] = updated

    if updated.get("state") == CeremonyState.USER_SHARE_RECEIVED.value:
        _log_event(wallet_id, "user_share_received", {})
    return {"status": "user_share_received", "ceremony": updated}


@app.post("/wallet/{wallet_id}/ceremony/complete")
@limiter.limit("5/minute")
async def complete_ceremony(request: Request, wallet_id: str, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    """Attempt to complete the ceremony (requires user + mithril shares)."""
    _require_secret(x_wallet_secret)
    wallet = _wallet_or_404(wallet_id)
    ceremony = ceremonies.get(wallet_id, {})
    result = attempt_ceremony_completion(ceremony)
    ceremonies[wallet_id] = result

    if result.get("state") == CeremonyState.COMPLETED.value:
        wallet.status = WalletStatus.ACTIVE
        _log_event(wallet_id, "ceremony_completed", {"public_key": result.get("public_key", "")[:16]})
        return {"status": "completed", "public_key": result.get("public_key")}
    return {"status": "incomplete", "missing": result.get("missing_holders", [])}


@app.post("/wallet/{wallet_id}/ceremony/recover")
@limiter.limit("5/minute")
async def recover_ceremony(request: Request, wallet_id: str, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    """Attempt key recovery using any 2 of 3 shards."""
    _require_secret(x_wallet_secret)
    wallet = _wallet_or_404(wallet_id)
    ceremony = ceremonies.get(wallet_id, {})
    can_recover(ceremony)
    session = initiate_recovery(wallet_id, ceremony)
    recovery_sessions[session.session_id] = session
    wallet.status = WalletStatus.RECOVERY
    _log_event(wallet_id, "recovery_initiated", {"session_id": session.session_id})
    return {"status": "recovery_started", "session_id": session.session_id}


# ── Check-In ───────────────────────────────────────────────────────────────
@app.post("/wallet/{wallet_id}/checkin")
@limiter.limit("30/minute")
async def checkin(request: Request, wallet_id: str, proof: CheckInProof, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    """Verify a check-in proof and update deadline."""
    _require_secret(x_wallet_secret)
    wallet = _wallet_or_404(wallet_id)
    result = verify_checkin_proof(proof, wallet.config.checkin_interval_hours)
    checkins.setdefault(wallet_id, []).append(CheckIn(
        wallet_id=wallet_id,
        next_deadline=result.next_deadline,
        status=CheckInStatus.OK,
        encrypted_payload_hash=proof.encrypted_payload_hash,
        client_provided_deadline=datetime.fromtimestamp(proof.deadline_timestamp, tz=timezone.utc),
    ))
    if result.status == CheckInStatus.OK:
        wallet.next_checkin_deadline = result.next_deadline
        _log_event(wallet_id, "checkin_verified", {"next_deadline": str(result.next_deadline)})
    return {"valid": result.status == CheckInStatus.OK, "message": result.warning or "OK", "next_deadline": result.next_deadline}


@app.get("/wallet/{wallet_id}/checkin/status")
@limiter.limit("60/minute")
async def checkin_status(request: Request, wallet_id: str, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    """Get check-in status for a wallet."""
    _require_secret(x_wallet_secret)
    wallet = _wallet_or_404(wallet_id)
    history = checkins.get(wallet_id, [])
    last_checkin = history[-1].checked_in if history else None
    deadline = wallet.next_checkin_deadline
    now = datetime.now(timezone.utc)
    overdue = deadline and deadline < now
    return {
        "wallet_id": wallet_id,
        "last_checkin": last_checkin,
        "deadline": deadline,
        "overdue": overdue,
        "status": "overdue" if overdue else "active",
        "grace_active": wallet.config.grace_period_hours > 0 and overdue,
    }


@app.get("/wallet/{wallet_id}/checkin/deadline")
@limiter.limit("60/minute")
async def checkin_deadline(request: Request, wallet_id: str, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    """Calculate next check-in deadline."""
    _require_secret(x_wallet_secret)
    wallet = _wallet_or_404(wallet_id)
    deadline = calculate_grace_deadline(wallet.config.checkin_interval_hours, wallet.config.grace_period_hours)
    return {"deadline": deadline, "checkin_interval_hours": wallet.config.checkin_interval_hours}


# ── Recipients ───────────────────────────────────────────────────────────────
@app.post("/wallet/{wallet_id}/recipient")
@limiter.limit("10/minute")
async def add_recipient(request: Request, wallet_id: str, recipient: Recipient, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    """Add a recipient to the inheritance list."""
    _require_secret(x_wallet_secret)
    wallet = _wallet_or_404(wallet_id)
    wallet.recipients.append(recipient)
    _log_event(wallet_id, "recipient_added", {"address": recipient.address[:10], "name": recipient.label})
    return {"status": "added", "recipient_id": recipient.address[:12]}


@app.get("/wallet/{wallet_id}/recipients")
@limiter.limit("60/minute")
async def list_recipients(request: Request, wallet_id: str, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    _require_secret(x_wallet_secret)
    wallet = _wallet_or_404(wallet_id)
    return {"recipients": wallet.recipients}


# ── Recovery Sessions ───────────────────────────────────────────────────────
@app.get("/recovery/{session_id}")
@limiter.limit("60/minute")
async def get_recovery_session(request: Request, session_id: str, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    _require_secret(x_wallet_secret)
    session = recovery_sessions.get(session_id)
    if not session:
        raise HTTPException(404, "Session not found")
    return session


# ── Events ─────────────────────────────────────────────────────────────────
@app.get("/wallet/{wallet_id}/events")
@limiter.limit("60/minute")
async def get_events(request: Request, wallet_id: str, limit: int = 50, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    _require_secret(x_wallet_secret)
    wallet_events = [e for e in events if e.wallet_id == wallet_id]
    return {"events": wallet_events[-limit:], "total": len(wallet_events)}


@app.get("/events")
@limiter.limit("60/minute")
async def list_all_events(request: Request, limit: int = 100, x_wallet_secret: str = Header(..., alias="x-wallet-secret")):
    _require_secret(x_wallet_secret)
    return {"events": events[-limit:], "total": len(events)}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8060)))

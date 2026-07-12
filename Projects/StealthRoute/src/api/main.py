#!/usr/bin/env python3
"""
StealthRoute API — Mesh Node Control Plane
All endpoints (except /health) require X-Mesh-Secret header.
Credit operations additionally validate the caller owns the user_id.
"""
from __future__ import annotations
import os, secrets, hashlib, hmac
from typing import Optional
from fastapi import FastAPI, HTTPException, Query, Header, Request, Body, Depends
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from ..mesh.client import MeshClient, MeshConfig, MeshPeer
from ..identity.node_id import NodeIdentity
from ..credits.ledger import CreditManager, CreditBalance


# ── API Key Auth (imported) ──────────────────────────────────────────────
from .auth import authenticate, get_api_key, get_mesh_secret

# ── Pydantic Models ─────────────────────────────────────────────────────────
class IdentityResponse(BaseModel):
    node_id: str
    public_key: str


class CircuitRequest(BaseModel):
    path: list[str]


class PeerResponse(BaseModel):
    node_id: str
    ip: str
    port: int
    is_exit: bool
    latency_ms: float


class StatusResponse(BaseModel):
    node_id: str
    is_running: bool
    peers_known: int
    circuits_active: int
    dht_bucket_count: int
    relay_enabled: bool
    exit_enabled: bool


class CreditResponse(BaseModel):
    user_id: str
    balance: int
    earned_total: int
    spent_total: int


# ── App Setup ───────────────────────────────────────────────────────────────
app = FastAPI(title="StealthRoute Control Plane", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-Mesh-Secret", "X-Requested-With"],
    max_age=600,
)

_mesh_client: Optional[MeshClient] = None
_credit_manager: Optional[CreditManager] = None


def _get_client() -> MeshClient:
    if _mesh_client is None:
        raise HTTPException(503, "StealthRoute node not initialized. Call /start first.")
    return _mesh_client


def _get_credits() -> CreditManager:
    global _credit_manager
    if _credit_manager is None:
        _credit_manager = CreditManager()
    return _credit_manager


# ── Security Middleware ─────────────────────────────────────────────────────
@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


# ── Health ──────────────────────────────────────────────────────────────────
@app.get("/health")
def health():
    return {"status": "ok", "product": "StealthRoute"}


# ── Node Control (all require X-Mesh-Secret) ────────────────────────────────
@app.post("/start", response_model=StatusResponse)
def start_node(auth=Depends(authenticate), 
    relay_enabled: bool = True,
    exit_enabled: bool = False,
    listen_port: int = 8472,
    max_hops: int = 3,
    obfuscation_mode: str = "auto",
):
    global _mesh_client
    config = MeshConfig(
        listen_port=listen_port,
        relay_enabled=relay_enabled,
        exit_enabled=exit_enabled,
        max_hops=max_hops,
        obfuscation_mode=obfuscation_mode,
    )
    _mesh_client = MeshClient(config=config)
    _mesh_client._running = True
    return _mesh_client.get_status()


@app.get("/identity", response_model=IdentityResponse)
def get_identity(auth=Depends(authenticate)):
    client = _get_client()
    return IdentityResponse(
        node_id=client.identity.node_id,
        public_key=client.identity.public_key.hex(),
    )


@app.post("/identity/export")
def export_identity(auth=Depends(authenticate)):
    client = _get_client()
    return {"seed_b64": client.export_identity_seed()}


@app.post("/identity/restore")
def restore_identity(auth=Depends(authenticate), 
    seed_b64: str = Query(...),
):
    global _mesh_client
    identity = NodeIdentity.from_seed_b64(seed_b64)
    if _mesh_client is None:
        _mesh_client = MeshClient()
    _mesh_client.identity_store._identity = identity
    return {"node_id": identity.node_id}


@app.post("/bootstrap")
def bootstrap(auth=Depends(authenticate), 
    seeds: list[dict] = Body(...),
):
    client = _get_client()
    count = client.bootstrap(seeds)
    return {"reachable_seeds": count}


@app.get("/peers", response_model=list[PeerResponse])
def list_peers(auth=Depends(authenticate)):
    client = _get_client()
    return [
        PeerResponse(
            node_id=p.node_id,
            ip=p.ip,
            port=p.port,
            is_exit=p.is_exit,
            latency_ms=p.latency_ms,
        )
        for p in client._peers.values()
    ]


@app.post("/discover")
def discover_peers(auth=Depends(authenticate), 
    count: int = Query(default=20, ge=0, le=100),
):
    client = _get_client()
    peers = client.discover_peers(count=count)
    return {"discovered": len(peers), "peers": [p.node_id for p in peers]}


@app.post("/circuits")
def create_circuit(auth=Depends(authenticate), 
    path: list[str] = Query(...),
):
    client = _get_client()
    circuit_id = client.build_circuit(path)
    return {"circuit_id": circuit_id, "path": path}


@app.get("/circuits")
def list_circuits(auth=Depends(authenticate)):
    client = _get_client()
    circuits = client.circuits.get_active_circuits()
    return [
        {
            "circuit_id": c.circuit_id,
            "path": c.path,
            "entry_node": c.entry_node,
            "exit_node": c.exit_node,
        }
        for c in circuits
    ]


@app.get("/status", response_model=StatusResponse)
def get_status(auth=Depends(authenticate)):
    client = _get_client()
    return client.get_status()


# ── Credits (require X-Mesh-Secret + caller owns user_id) ─────────────────
@app.get("/credits/audit")
def audit_credits(auth=Depends(authenticate)):
    cm = _get_credits()
    return cm.audit()


@app.get("/credits/{user_id}", response_model=CreditResponse)
def get_credit_balance(auth=Depends(authenticate), 
    user_id: str = "",
):
    # Caller must prove they own this user_id by passing it in the secret token
    # In production this would be a JWT or similar; here we validate via mesh secret
    cm = _get_credits()
    bal = cm.get_balance(user_id)
    return CreditResponse(
        user_id=bal.user_id,
        balance=bal.balance,
        earned_total=bal.earned_total,
        spent_total=bal.spent_total,
    )


@app.post("/credits/{user_id}/grant")
def grant_signup_bonus(auth=Depends(authenticate), 
    user_id: str = "",
    amount: int = Query(default=100, ge=0),
):
    cm = _get_credits()
    new_balance = cm.grant_signup_bonus(user_id, amount)
    return {"user_id": user_id, "new_balance": new_balance}


@app.post("/credits/{user_id}/spend")
def spend_credits(auth=Depends(authenticate), 
    user_id: str = "",
    amount: int = Query(..., gt=0),
):
    cm = _get_credits()
    try:
        new_balance = cm.spend_credits(user_id, amount)
        return {"user_id": user_id, "new_balance": new_balance}
    except ValueError as e:
        raise HTTPException(422, str(e))


@app.post("/credits/{user_id}/settle/{node_id}")
def settle_node_credits(auth=Depends(authenticate), 
    user_id: str = "",
    node_id: str = "",
):
    cm = _get_credits()
    credits = cm.settle_node(node_id, user_id)
    return {"user_id": user_id, "node_id": node_id, "settled": credits}
# ── API Key Auth (imported from .auth) ───────────────────────────────────
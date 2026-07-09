#!/usr/bin/env python3
"""
IronGate API — Host IDS Backend
All endpoints require X-API-Key header.
"""
import os, time
from datetime import datetime, timezone
from threading import Thread

from fastapi import FastAPI, HTTPException, Request, Header
from fastapi.middleware.cors import CORSMiddleware as CORS
from fastapi.responses import JSONResponse
from contextlib import asynccontextmanager

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from ebpf.probe import eBPFProbe, create_probe, NetworkEvent, ConnectionSummary
from detection.engine import DetectionEngine, get_builtin_rules, DetectionRule

limiter = Limiter(key_func=get_remote_address, default_limits=["100/minute"])

IRONGATE_API_KEY = os.environ.get("IRONGATE_API_KEY", "")


def _require_api_key(x_api_key: str = Header(..., alias="x-api-key")) -> str:
    if not IRONGATE_API_KEY:
        raise HTTPException(503, {
            "error": "auth_not_configured",
            "message": "IRONGATE_API_KEY is not set — cannot verify requests.",
        })
    if not hmac.compare_digest(x_api_key, IRONGATE_API_KEY):
        raise HTTPException(401, {"error": "unauthorized", "message": "Invalid X-API-Key"})
    return x_api_key


import hmac
probe = eBPFProbe()
engine = DetectionEngine(probe)
probe.attach(engine.on_network_event)
_scheduler_thread: Thread | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    probe.start()
    global _scheduler_thread
    _scheduler_thread = Thread(target=_run_periodic_detection, daemon=True)
    _scheduler_thread.start()
    print(f"[IronGate] Probe started with {len(engine.rules)} detection rules")
    yield
    probe.stop()


app = FastAPI(
    title="IronGate API",
    version="0.1.0",
    description="Host-based IDS using eBPF — port scan, lateral movement, beaconing detection",
    lifespan=lifespan,
)
app.add_middleware(CORS, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


def _run_periodic_detection():
    while True:
        time.sleep(30)
        engine.run_batch_detection()


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "service": "irongate",
        "rules": len(engine.rules),
        "time": datetime.now(timezone.utc).isoformat(),
    }


@app.get("/alerts")
@limiter.limit("60/minute")
async def list_alerts(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
    severity: str | None = None,
    limit: int = 50,
):
    _require_api_key(x_api_key)
    return {
        "alerts": engine.get_alerts(severity=severity, limit=limit),
        "total": len(engine.alerts),
    }


@app.get("/alerts/{alert_id}")
@limiter.limit("60/minute")
async def get_alert(
    request: Request,
    alert_id: str,
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    for i, a in enumerate(reversed(engine.alerts)):
        if f"irg-{len(engine.alerts) - i}" == alert_id:
            return a
    raise HTTPException(404, "Alert not found")


@app.post("/alerts/{alert_id}/resolve")
@limiter.limit("30/minute")
async def resolve_alert(
    request: Request,
    alert_id: str,
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    for a in engine.alerts:
        if f"irg-{a.get('id', '')}" == alert_id:
            a["status"] = "resolved"
            return {"status": "resolved", "alert_id": alert_id}
    raise HTTPException(404, "Alert not found")


@app.get("/connections")
@limiter.limit("60/minute")
async def list_connections(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    return {
        "connections": list(probe.get_connections().values()),
        "count": len(probe.get_connections()),
    }


@app.get("/events")
@limiter.limit("60/minute")
async def list_events(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
    limit: int = 100,
):
    _require_api_key(x_api_key)
    return {
        "events": [vars(e) if hasattr(e, '__dict__') else e for e in probe.get_events(limit=limit)],
        "count": len(probe.get_events(limit=0)),
    }


@app.get("/rules")
@limiter.limit("60/minute")
async def list_rules(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    return {
        "rules": [{
            "id": r.id, "name": r.name, "description": r.description,
            "category": r.category, "severity": r.severity, "status": r.status,
        } for r in engine.rules],
        "total": len(engine.rules),
    }


@app.post("/rules")
@limiter.limit("10/minute")
async def add_rule(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    from detection.engine import DetectionRule as DR
    body = await request.json()
    rule = DR(**body)
    engine.load_rule(rule)
    return {"status": "added", "rule_id": rule.id}


@app.post("/rules/reload")
@limiter.limit("5/minute")
async def reload_rules(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    engine.rules = get_builtin_rules()
    return {"status": "reloaded", "count": len(engine.rules)}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8070)))
#!/usr/bin/env python3
"""
Sentinel API — Privacy-First SIEM
All endpoints require X-API-Key header.
"""
import os, hmac
from fastapi import FastAPI, HTTPException, UploadFile, File, BackgroundTasks, Query, Request, Header
from fastapi.middleware.cors import CORSMiddleware as CORS
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Optional

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from shared.models import OCSFEvent, LogSourceType
from storage.sqlite_backend import (
    init_db, ingest_event, ingest_batch, query_events, search_events,
    upsert_rule, list_rules, get_rule,
    create_alert, get_alerts, update_alert_status, get_alert_counts,
    upsert_source, list_sources, get_dashboard_stats,
)
from normalizer.normalizer import normalize
from detection.engine import BUILTIN_RULES, detect, compute_anomaly_scores
from alerts.routing import route_alert

DB_PATH = os.environ.get("SENTINEL_DB", "/tmp/sentinel.db")
ALLOWED_ORIGINS = os.environ.get("ALLOWED_ORIGINS", "*").split(",")
SENTINEL_API_KEY = os.environ.get("SENTINEL_API_KEY", "")
limiter = Limiter(key_func=get_remote_address, default_limits=["60/minute"])


def _require_api_key(x_api_key: str = Header(..., alias="x-api-key")) -> str:
    if not SENTINEL_API_KEY:
        raise HTTPException(503, {
            "error": "auth_not_configured",
            "message": "SENTINEL_API_KEY is not set — cannot verify requests.",
        })
    if not hmac.compare_digest(x_api_key, SENTINEL_API_KEY):
        raise HTTPException(401, {"error": "unauthorized", "message": "Invalid X-API-Key"})
    return x_api_key


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    init_db(DB_PATH)
    print("[Sentinel] DB initialized")
    for rule in BUILTIN_RULES:
        upsert_rule(rule, DB_PATH)
    print(f"[Sentinel] {len(BUILTIN_RULES)} built-in rules loaded")
    yield
    print("[Sentinel] Shutting down...")


app = FastAPI(
    title="Sentinel API",
    version="0.1.0",
    description="Privacy-first SIEM — OCSF normalization, Sigma detection, MITRE mapping",
    lifespan=lifespan,
)
app.add_middleware(
    CORS,
    allow_origins=ALLOWED_ORIGINS,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers_middleware(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


# ── Health ─────────────────────────────────────────────────────────────────
@app.get("/health")
async def health():
    return {"status": "ok", "service": "sentinel", "time": datetime.now(timezone.utc).isoformat()}


# ── Ingest ─────────────────────────────────────────────────────────────────
@app.post("/ingest")
@limiter.limit("100/minute")
async def ingest(
    request: Request,
    background_tasks: BackgroundTasks,
    source: str = Query(...),
    source_type: str = Query(...),
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    raw = await request.body()
    try:
        text = raw.decode()
    except Exception:
        return {"error": "Invalid UTF-8"}, 400

    lines = [l for l in text.strip().split("\n") if l.strip()]
    events = []
    for i, line in enumerate(lines):
        ev = normalize(line, source, source_type)
        if ev:
            events.append(ev)
            ingest_event(ev, DB_PATH)

    return {"ingested": len(events), "total": len(lines)}


@app.post("/ingest/batch")
@limiter.limit("20/minute")
async def ingest_batch_ep(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    body = await request.json()
    events = [OCSFEvent(**e) for e in body.get("events", [])]
    count = ingest_batch(events, DB_PATH)
    return {"stored": count, "total": len(events)}


# ── Query ──────────────────────────────────────────────────────────────────
@app.get("/events")
@limiter.limit("60/minute")
async def query(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
    source: Optional[str] = None,
    class_uid: Optional[int] = None,
    severity: Optional[str] = None,
    start: Optional[str] = None,
    end: Optional[str] = None,
    limit: int = Query(default=100, le=1000),
    offset: int = 0,
):
    _require_api_key(x_api_key)
    start_dt = datetime.fromisoformat(start) if start else None
    end_dt = datetime.fromisoformat(end) if end else None
    events = query_events(
        db_path=DB_PATH,
        source=source,
        class_uid=class_uid,
        severity=severity,
        start_time=start_dt,
        end_time=end_dt,
        limit=limit,
        offset=offset,
    )
    return {"events": events, "count": len(events), "limit": limit, "offset": offset}


@app.get("/search")
@limiter.limit("30/minute")
async def search(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
    q: str = Query(...),
    limit: int = Query(default=50, le=200),
):
    _require_api_key(x_api_key)
    results = search_events(q, DB_PATH, limit)
    return {"results": results, "count": len(results), "query": q}


# ── Detection ───────────────────────────────────────────────────────────────
@app.post("/detect")
@limiter.limit("30/minute")
async def run_detection(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    body = await request.json()
    time_window_h = body.get("time_window_hours", 24)
    results = detect(time_window_h, DB_PATH)
    return {"alerts_triggered": len(results), "results": results}


@app.get("/rules")
@limiter.limit("60/minute")
async def get_rules(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
    status: Optional[str] = None,
):
    _require_api_key(x_api_key)
    return {"rules": list_rules(status, DB_PATH)}


@app.post("/rules")
@limiter.limit("20/minute")
async def add_rule(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    from shared.models import DetectionRule
    body = await request.json()
    rule = DetectionRule(**body)
    upsert_rule(rule, DB_PATH)
    return {"status": "added", "rule_id": rule.id}


# ── Alerts ─────────────────────────────────────────────────────────────────
@app.get("/alerts")
@limiter.limit("60/minute")
async def get_alerts_ep(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
    status: Optional[str] = None,
    severity: Optional[str] = None,
    limit: int = 50,
    offset: int = 0,
):
    _require_api_key(x_api_key)
    return {"alerts": get_alerts(DB_PATH, status, severity, limit, offset)}


@app.patch("/alerts/{alert_id}")
@limiter.limit("60/minute")
async def update_alert_ep(
    request: Request,
    alert_id: int,
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    body = await request.json()
    new_status = body.get("status", "open")
    from shared.models import AlertStatus
    try:
        update_alert_status(alert_id, AlertStatus(new_status), DB_PATH)
    except Exception:
        return {"error": "Invalid status"}, 400
    return {"status": "updated"}


@app.get("/alerts/counts")
@limiter.limit("60/minute")
async def alert_counts(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    return get_alert_counts(DB_PATH)


# ── Sources ────────────────────────────────────────────────────────────────
@app.get("/sources")
@limiter.limit("60/minute")
async def get_sources(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    return {"sources": list_sources(DB_PATH)}


@app.post("/sources")
@limiter.limit("20/minute")
async def register_source(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    body = await request.json()
    from shared.models import LogSource
    src = LogSource(**body)
    upsert_source(src, DB_PATH)
    return {"status": "registered", "source": src.name}


# ── Dashboard ───────────────────────────────────────────────────────────────
@app.get("/dashboard/stats")
@limiter.limit("60/minute")
async def dashboard_stats(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    return get_dashboard_stats(DB_PATH)


@app.get("/dashboard/timeline")
@limiter.limit("30/minute")
async def timeline(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
    hours: int = Query(default=24, le=168),
):
    _require_api_key(x_api_key)
    from datetime import timedelta
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    events = query_events(db_path=DB_PATH, start_time=cutoff, limit=500)
    return {"events": events, "hours": hours, "count": len(events)}


# ── Normalize (standalone) ──────────────────────────────────────────────────
@app.post("/normalize")
@limiter.limit("100/minute")
async def normalize_ep(
    request: Request,
    source: str = Query(...),
    source_type: str = Query(...),
    x_api_key: str = Header(..., alias="x-api-key"),
):
    _require_api_key(x_api_key)
    body = await request.json()
    lines = body.get("lines", [])
    results = [normalize(l, source, source_type) for l in lines]
    return {"events": [e for e in results if e is not None], "count": len(results)}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8040)))
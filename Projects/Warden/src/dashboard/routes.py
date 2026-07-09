#!/usr/bin/env python3
"""Warden Dashboard API — FastAPI dashboard endpoints with Pydantic models."""
import os, hmac
from datetime import datetime, timezone
from typing import Optional
from threading import Thread

from fastapi import FastAPI, HTTPException, Request, Header
from fastapi.middleware.cors import CORSMiddleware as CORS
from fastapi.responses import JSONResponse
from contextlib import asynccontextmanager
from pydantic import BaseModel, Field
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from ebpf.probe import eBPFProbe
from detection.engine import DetectionEngine, DetectionRule
from data import WardenDB
from enrichment import Enricher
from notifications import Notifier, AlertPayload


# ── Pydantic Models ──────────────────────────────────────────────────────────

class AlertResponse(BaseModel):
    id: int
    rule_id: str
    rule_name: str
    severity: str
    category: str
    message: str
    src_ip: str
    dst_ip: str
    dst_port: Optional[int]
    timestamp: str
    mitre_tactics: list[str]
    mitre_techniques: list[str]
    event_count: int
    status: str = "open"
    enrichment: Optional[dict] = None


class ConnectionResponse(BaseModel):
    src_ip: str
    dst_ip: str
    dst_port: int
    total_connections: int
    unique_pids: int
    bytes_sent: int
    bytes_recv: int
    first_seen: str
    last_seen: str
    protocols: list[str]
    is_internal: bool
    alerts: list[str] = []


class HealthResponse(BaseModel):
    status: str
    service: str
    version: str
    rules: int
    connections: int
    alerts_total: int
    alerts_open: int
    uptime_seconds: float


# ── App Setup ───────────────────────────────────────────────────────────────

limiter = Limiter(key_func=get_remote_address, default_limits=["100/minute"])

WARDEN_API_KEY = os.environ.get("WARDEN_API_KEY", "")
probe = eBPFProbe()
engine = DetectionEngine()
db = WardenDB()
enricher = Enricher()
notifier = Notifier()
probe.attach(engine.on_network_event)

_scheduler_thread: Thread | None = None
_start_time: datetime | None = None


def _require_api_key(x_api_key: str = Header(..., alias="x-api-key")) -> str:
    if not WARDEN_API_KEY:
        raise HTTPException(503, {
            "error": "auth_not_configured",
            "message": "WARDEN_API_KEY is not set — cannot verify requests.",
        })
    if not hmac.compare_digest(x_api_key, WARDEN_API_KEY):
        raise HTTPException(401, {"error": "unauthorized", "message": "Invalid X-API-Key"})
    return x_api_key


def _run_periodic_detection():
    while True:
        import time as time_mod
        time_mod.sleep(30)
        engine.run_batch_detection(probe.get_connections(), probe._conn_history)


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _start_time
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    _start_time = datetime.now(timezone.utc)
    probe.start()
    global _scheduler_thread
    _scheduler_thread = Thread(target=_run_periodic_detection, daemon=True)
    _scheduler_thread.start()
    print(f"[Warden] Probe started with {len(engine.rules)} detection rules")
    yield
    probe.stop()


app = FastAPI(
    title="Warden API",
    version="0.3.0",
    description="Host-based IDS — port scan, lateral movement, C2 beaconing, ARP spoof, data exfil, brute force detection. MITHRIL cooperative.",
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


# ── Health ──────────────────────────────────────────────────────────────────

@app.get("/health", response_model=HealthResponse)
async def health():
    uptime = (datetime.now(timezone.utc) - _start_time).total_seconds() if _start_time else 0
    return HealthResponse(
        status="ok", service="warden", version="0.3.0",
        rules=len(engine.rules),
        connections=len(probe.get_connections()),
        alerts_total=len(engine.alerts),
        alerts_open=db.alert_stats()["open"],
        uptime_seconds=uptime,
    )


# ── Alerts ─────────────────────────────────────────────────────────────────

@app.get("/alerts")
@limiter.limit("60/minute")
async def list_alerts(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
    severity: Optional[str] = None,
    category: Optional[str] = None,
    status: str = "open",
    limit: int = 50,
):
    _require_api_key(x_api_key)
    alerts = engine.get_alerts(severity=severity, limit=limit)
    if category:
        alerts = [a for a in alerts if a["category"] == category]
    # Enrich each alert
    for alert in alerts:
        enriched = enricher.enrich(alert)
        alert["enrichment"] = {
            "src_country": enriched.src_country,
            "src_asn": enriched.src_asn,
            "reputation_score": enriched.reputation_score,
            "threat_labels": enriched.threat_labels,
        }
    return {"alerts": alerts, "total": len(engine.alerts)}


@app.get("/alerts/{alert_id}")
@limiter.limit("60/minute")
async def get_alert(request: Request, alert_id: str, x_api_key: str = Header(..., alias="x-api-key")):
    _require_api_key(x_api_key)
    for i, a in enumerate(reversed(engine.alerts)):
        if f"wd-{len(engine.alerts) - i}" == alert_id:
            enriched = enricher.enrich(a)
            return {**a, "enrichment": {
                "src_country": enriched.src_country,
                "src_asn": enriched.src_asn,
                "reputation_score": enriched.reputation_score,
                "threat_labels": enriched.threat_labels,
            }}
    raise HTTPException(404, "Alert not found")


@app.post("/alerts/{alert_id}/resolve")
@limiter.limit("30/minute")
async def resolve_alert(request: Request, alert_id: str, x_api_key: str = Header(..., alias="x-api-key")):
    _require_api_key(x_api_key)
    # Try resolving in memory
    for a in engine.alerts:
        if a.get("id") == alert_id or f"wd-{a.get('rule_id', '')}" == alert_id:
            a["status"] = "resolved"
            # Also resolve in DB if stored
            try:
                db.resolve_alert(int(alert_id.split("-")[-1]))
            except Exception:
                pass
            return {"status": "resolved", "alert_id": alert_id}
    raise HTTPException(404, "Alert not found")


@app.post("/alerts/{alert_id}/notify")
@limiter.limit("10/minute")
async def resend_alert_notification(request: Request, alert_id: str, x_api_key: str = Header(..., alias="x-api-key")):
    """Manually re-send a past alert to all notification channels."""
    _require_api_key(x_api_key)
    for a in engine.alerts:
        if a.get("id") == alert_id or f"wd-{a.get('rule_id', '')}" == alert_id:
            payload = AlertPayload(
                rule_id=a["rule_id"], rule_name=a["rule_name"], severity=a["severity"],
                category=a["category"], message=a["message"], src_ip=a["src_ip"],
                dst_ip=a["dst_ip"], dst_port=a.get("dst_port"),
                timestamp=a["timestamp"], mitre_tactics=a.get("mitre_tactics", []),
                mitre_techniques=a.get("mitre_techniques", []),
                event_count=a.get("event_count", 1),
            )
            results = notifier.notify(payload)
            return {"status": "sent", "channels": results}
    raise HTTPException(404, "Alert not found")


# ── Connections ──────────────────────────────────────────────────────────────

@app.get("/connections")
@limiter.limit("60/minute")
async def list_connections(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
    limit: int = 200,
):
    _require_api_key(x_api_key)
    conns = list(probe.get_connections().values())
    return {"connections": conns[-limit:], "count": len(conns)}


@app.get("/connections/top")
@limiter.limit("30/minute")
async def top_connections(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
    limit: int = 20,
    sort_by: str = "bytes",
):
    """Return top connections by bytes sent/received or connection count."""
    _require_api_key(x_api_key)
    conns = list(probe.get_connections().values())
    if sort_by == "bytes":
        conns.sort(key=lambda c: c.bytes_sent + c.bytes_recv, reverse=True)
    elif sort_by == "count":
        conns.sort(key=lambda c: c.total_connections, reverse=True)
    return {"connections": conns[:limit], "count": len(conns)}


# ── Events ─────────────────────────────────────────────────────────────────

@app.get("/events")
@limiter.limit("60/minute")
async def list_events(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
    limit: int = 200,
):
    _require_api_key(x_api_key)
    events = probe.get_events(limit=limit)
    return {"events": [vars(e) if hasattr(e, "__dict__") else e for e in events], "count": len(probe.get_events(limit=0))}


# ── Rules ──────────────────────────────────────────────────────────────────

@app.get("/rules")
@limiter.limit("60/minute")
async def list_rules(request: Request, x_api_key: str = Header(..., alias="x-api-key")):
    _require_api_key(x_api_key)
    from rules.warden.rules import WARDEN_RULES
    from rules.warden.manager import RuleManager
    rm = RuleManager()
    return {
        "rules": [{"id": r.id, "name": r.name, "description": r.description,
                   "category": r.category, "severity": r.severity, "status": r.status}
                  for r in rm.list_all()],
        "total": len(rm.list_all()),
        "stats": rm.stats(),
    }


@app.post("/rules")
@limiter.limit("10/minute")
async def add_rule(request: Request, x_api_key: str = Header(..., alias="x-api-key")):
    _require_api_key(x_api_key)
    body = await request.json()
    rule = DetectionRule(**body)
    engine.load_rule(rule)
    return {"status": "added", "rule_id": rule.id}


@app.post("/rules/reload")
@limiter.limit("5/minute")
async def reload_rules(request: Request, x_api_key: str = Header(..., alias="x-api-key")):
    _require_api_key(x_api_key)
    from rules.warden.rules import load_rules
    engine.rules = load_rules()
    return {"status": "reloaded", "count": len(engine.rules)}


# ── Statistics ──────────────────────────────────────────────────────────────

@app.get("/stats")
@limiter.limit("30/minute")
async def stats(request: Request, x_api_key: str = Header(..., alias="x-api-key")):
    """Dashboard summary statistics."""
    _require_api_key(x_api_key)
    alert_stats = db.alert_stats()
    rule_stats = db.get_rule_stats()
    return {
        "alerts": alert_stats,
        "rules": {"total": len(engine.rules), "active": len([r for r in engine.rules.values() if r.status == "active"])},
        "connections": {"total": len(probe.get_connections())},
        "top_rules": rule_stats[:10],
    }


@app.get("/stats/timeline")
@limiter.limit("30/minute")
async def alert_timeline(
    request: Request,
    x_api_key: str = Header(..., alias="x-api-key"),
    hours: int = 24,
):
    """Alert frequency timeline for dashboards."""
    _require_api_key(x_api_key)
    events = db.query_events(since_hours=hours, limit=0)
    from collections import Counter
    from datetime import datetime, timedelta
    now = datetime.now(timezone.utc)
    buckets: dict[str, int] = {}
    for h in range(hours):
        bucket = (now - timedelta(hours=h)).strftime("%Y-%m-%d %H:00")
        buckets[bucket] = 0
    for row in events:
        try:
            ts = datetime.fromisoformat(row["timestamp"])
            bucket = ts.strftime("%Y-%m-%d %H:00")
            if bucket in buckets:
                buckets[bucket] += 1
        except Exception:
            continue
    return {"buckets": buckets, "unit": "hour"}


# ── ARP ───────────────────────────────────────────────────────────────────────

@app.post("/arp")
async def report_arp(request: Request, x_api_key: str = Header(..., alias="x-api-key")):
    _require_api_key(x_api_key)
    body = await request.json()
    engine.on_arp_event(body["ip"], body["mac"])
    return {"status": "ok"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8071)))

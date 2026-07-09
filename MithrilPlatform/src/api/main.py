"""
MITHRIL Platform API — FastAPI gateway + core endpoints.
Routes requests to product services, aggregates alerts, manages billing.
"""
from __future__ import annotations
import os
import logging
import asyncio
from datetime import datetime

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from contextlib import asynccontextmanager

from shared.models import (
    Alert, AlertSummary, AlertSource, AlertSeverity, AlertStatus,
    CorrelatedIncident, ProductStatus, Invoice, UsageRecord, OrgProfile
)
from api.alerts.engine import AlertCorrelationEngine
from api.alerts.sse import get_publisher
from api.billing.manager import BillingManager
from api.registry.manager import ProductRegistryManager

logging.basicConfig(level=logging.INFO)
log = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Singleton instances (initialized at startup via lifespan)
# ---------------------------------------------------------------------------
_ace: AlertCorrelationEngine | None = None
_billing: BillingManager | None = None
_registry: ProductRegistryManager | None = None


def _get_ace() -> AlertCorrelationEngine:
    if _ace is None:
        raise RuntimeError("API not initialized — server must be started via uvicorn")
    return _ace


def _get_billing() -> BillingManager:
    if _billing is None:
        raise RuntimeError("API not initialized — server must be started via uvicorn")
    return _billing


def _get_registry() -> ProductRegistryManager:
    if _registry is None:
        raise RuntimeError("API not initialized — server must be started via uvicorn")
    return _registry


@asynccontextmanager
async def lifespan(app: FastAPI):
    global _ace, _billing, _registry
    _ace = AlertCorrelationEngine()
    _billing = BillingManager()
    _registry = ProductRegistryManager()
    # Attach SSE publisher to alert engine for real-time streaming
    _ace.attach_publisher(get_publisher())
    log.info("MITHRIL Platform API started (SSE streaming enabled)")
    yield
    _ace = None
    _billing = None
    _registry = None
    log.info("MITHRIL Platform API shutdown")


app = FastAPI(title="MITHRIL Platform API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------------------------------------------------------------------------
# Health
# ---------------------------------------------------------------------------
@app.get("/health")
async def health():
    return {"status": "ok", "service": "mithril-platform"}


# ---------------------------------------------------------------------------
# Product Registry
# ---------------------------------------------------------------------------
@app.get("/products", response_model=list[dict])
async def list_products():
    return _get_registry().list_products_full()


@app.get("/products/{product_id}", response_model=dict)
async def get_product(product_id: str):
    manifest = _get_registry().get_product(product_id)
    if not manifest:
        raise HTTPException(404, f"Product {product_id} not found")
    status = await _get_registry().get_product_status(product_id)
    return {**manifest, "status": status}


@app.get("/products/{product_id}/status", response_model=ProductStatus)
async def get_product_status(product_id: str):
    return await _get_registry().get_product_status(product_id)


# ---------------------------------------------------------------------------
# Unified Alert Feed
# ---------------------------------------------------------------------------
@app.get("/alerts", response_model=list[AlertSummary])
async def list_alerts(
    source: AlertSource | None = None,
    severity: AlertSeverity | None = None,
    status: AlertStatus | None = None,
    limit: int = 50,
    offset: int = 0,
):
    return _get_ace().list_alerts(source=source, severity=severity, status=status, limit=limit, offset=offset)


@app.get("/alerts/correlated", response_model=list[CorrelatedIncident])
async def list_correlated_incidents(limit: int = 50):
    """Cross-product correlated incidents."""
    return _get_ace().list_correlated_incidents(limit=limit)


@app.get("/alerts/predictions", response_model=list[dict])
async def list_predictions():
    """ML predictions on active incidents."""
    return _get_ace().list_predictions()


# NOTE: /alerts/{alert_id} must come AFTER specific routes above (FastAPI path order)
@app.get("/alerts/{alert_id}", response_model=Alert)
async def get_alert(alert_id: str):
    alert = _get_ace().get_alert(alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")
    return alert


@app.post("/alerts/{alert_id}/acknowledge", response_model=Alert)
async def acknowledge_alert(alert_id: str):
    alert = _get_ace().acknowledge_alert(alert_id)
    if not alert:
        raise HTTPException(404, "Alert not found")
    return alert


@app.post("/alerts/{alert_id}/escalate", response_model=Alert)
async def escalate_alert(alert_id: str, note: str = ""):
    alert = _get_ace().escalate_alert(alert_id, note)
    if not alert:
        raise HTTPException(404, "Alert not found")
    return alert


@app.post("/alerts/ingest", response_model=Alert)
async def ingest_alert(alert: Alert):
    """Ingest an alert from a product service (internal API)."""
    return _get_ace().ingest_alert(alert)


# ---------------------------------------------------------------------------
# Real-time SSE streaming
# ---------------------------------------------------------------------------
from api.alerts.sse import router as sse_router, get_publisher

app.include_router(sse_router)


@app.get("/alerts/stream/stats")
async def stream_stats():
    """Number of active SSE subscribers."""
    return {
        "subscribers": get_publisher().subscriber_count,
        "service": "mithril-platform-sse"
    }


# ---------------------------------------------------------------------------
# Billing
# ---------------------------------------------------------------------------
@app.get("/billing/invoice", response_model=Invoice)
async def get_invoice(org_id: str):
    return _get_billing().get_invoice(org_id)


@app.get("/billing/invoices", response_model=list[Invoice])
async def list_invoices(org_id: str, status: str | None = None):
    """List all invoices for an org, optionally filtered by status."""
    return _get_billing().list_invoices(org_id, status=status)


@app.post("/billing/invoice/generate", response_model=Invoice)
async def generate_monthly_invoice(org_id: str):
    """Generate and finalize the current month's invoice."""
    invoice = _get_billing().get_invoice(org_id)
    # Add to org's invoice history
    org = _get_billing()._get_org(org_id)
    org.invoices.append(invoice)
    return _get_billing().finalize_invoice(org_id, invoice.id)


@app.post("/billing/invoice/{invoice_id}/pay", response_model=Invoice)
async def pay_invoice(org_id: str, invoice_id: str, payment_method: str = "stripe"):
    """Record payment on a finalized invoice."""
    return _get_billing().pay_invoice(org_id, invoice_id, payment_method)


@app.get("/billing/usage", response_model=list[UsageRecord])
async def get_usage(org_id: str):
    return _get_billing().get_usage(org_id)


@app.post("/billing/limit")
async def set_spend_limit(org_id: str, limit_cents: int):
    _get_billing().set_spend_limit(org_id, limit_cents)
    return {"status": "ok", "limit_cents": limit_cents}


# -------------------------------------------------------------------------
# Updates (self-hosted)
# -------------------------------------------------------------------------
@app.get("/updates/check")
async def check_updates():
    """
    Check for available updates from the update channel.
    Returns per-product update status for all registered products.
    """
    import httpx
    channel_url = os.getenv("MITHRIL_UPDATE_CHANNEL", "http://localhost:9090")
    products = ["redflag", "ghostout", "codehunter", "argus", "threatscan",
                "sentinel", "stealthroute", "ciphergate", "passkeyvault", "warden"]
    results = []
    async with httpx.AsyncClient(timeout=10.0) as client:
        for pid in products:
            try:
                resp = await client.get(f"{channel_url}/versions/{pid}/latest")
                if resp.status_code == 404:
                    results.append({"product_id": pid, "status": "not_registered"})
                    continue
                latest = resp.json()
                results.append({
                    "product_id": pid,
                    "status": "ok",
                    "latest_version": latest.get("version"),
                    "changelog": latest.get("changelog", "")[:120],
                    "release_date": latest.get("release_date"),
                })
            except Exception as exc:
                results.append({"product_id": pid, "status": "unreachable", "error": str(exc)})
    return {"products": results, "channel_url": channel_url}


@app.post("/updates/apply")
async def apply_update(product_id: str, version: str | None = None):
    """Trigger update apply via mithrilctl (async — logs to Loki)."""
    import subprocess
    cmd = ["python", "-m", "cli.update_channel", "apply", product_id]
    if version:
        cmd.append(version)
    subprocess.Popen(cmd, stdout=open("/dev/shm/update_apply.log", "w"), stderr=subprocess.STDOUT)
    return {"status": "scheduled", "product_id": product_id, "version": version or "latest"}


# ---------------------------------------------------------------------------
# Gateway proxy
# ---------------------------------------------------------------------------
PRODUCT_SERVICE_URLS = {
    "redflag": os.getenv("REDFLAG_URL", "http://localhost:8001"),
    "ghostout": os.getenv("GHOSTOUT_URL", "http://localhost:8030"),
    "codehunter": os.getenv("CODEHUNTER_URL", "http://localhost:8766"),
    "threatscan": os.getenv("THREATSCAN_URL", "http://localhost:8765"),
    "sentinel": os.getenv("SENTINEL_URL", "http://localhost:8002"),
    "argus": os.getenv("ARGUS_URL", "http://localhost:8003"),
    "stealthroute": os.getenv("STEALTHROUTE_URL", "http://localhost:8004"),
}


@app.api_route("/proxy/{product_id}/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def proxy_to_product(product_id: str, path: str, request: Request):
    base_url = PRODUCT_SERVICE_URLS.get(product_id)
    if not base_url:
        raise HTTPException(404, f"Product {product_id} not registered in gateway")

    target_url = f"{base_url}/{path}"
    body = await request.body()

    import httpx
    async with httpx.AsyncClient(timeout=30.0) as client:
        try:
            resp = await client.request(
                method=request.method,
                url=target_url,
                headers={k: v for k, v in request.headers.items()
                         if k.lower() not in ("host", "content-length")},
                content=body or None,
            )
        except httpx.ConnectError:
            raise HTTPException(503, f"Product {product_id} is unreachable")

    return JSONResponse(
        content=resp.json() if resp.headers.get("content-type", "").startswith("application/json") else resp.text,
        status_code=resp.status_code,
    )


# ---------------------------------------------------------------------------
# Org
# ---------------------------------------------------------------------------
@app.get("/products/{product_id}/alerts", response_model=list[AlertSummary])
async def get_product_alerts(product_id: str, limit: int = 20):
    """Recent alerts from a specific product."""
    return _get_ace().list_alerts(source=AlertSource(product_id), limit=limit)


@app.get("/products/{product_id}/alerts/stats", response_model=dict)
async def get_product_alert_stats(product_id: str):
    """Alert counts by severity + status for a specific product."""
    alerts = _get_ace().list_alerts(source=AlertSource(product_id), limit=500)
    stats = {
        "total": len(alerts),
        "by_severity": {},
        "by_status": {},
        "recent_24h": 0,
    }
    now = datetime.utcnow()
    for a in alerts:
        stats["by_severity"][a.severity.value] = stats["by_severity"].get(a.severity.value, 0) + 1
        stats["by_status"][a.status.value] = stats["by_status"].get(a.status.value, 0) + 1
        age = (now - a.created_at).total_seconds()
        if age < 86400:
            stats["recent_24h"] += 1
    return stats


@app.get("/products/{product_id}/incidents", response_model=list[CorrelatedIncident])
async def get_product_incidents(product_id: str, limit: int = 20):
    """Correlated incidents involving a specific product."""
    all_incidents = _get_ace().list_correlated_incidents(limit=100)
    return [i for i in all_incidents if product_id in i.alert_sources][:limit]


@app.get("/products/{product_id}/predictions", response_model=list[dict])
async def get_product_predictions(product_id: str):
    """Active predictions for alerts from a specific product."""
    all_preds = _get_ace().list_predictions()
    alerts = _get_ace().list_alerts(source=AlertSource(product_id), limit=500)
    alert_ids = {a.id for a in alerts}
    return [p for p in all_preds if p.get("alert_id") in alert_ids or p.get("incident_id") in {i.id for i in _get_ace().list_correlated_incidents(limit=100) if product_id in i.alert_sources}]


@app.get("/org", response_model=OrgProfile)
async def get_org(org_id: str):
    return _get_billing().get_org(org_id)


# ---------------------------------------------------------------------------
# ML Model Management (self-hosted retraining)
# ---------------------------------------------------------------------------
@app.get("/ml/stats", response_model=dict)
async def ml_stats():
    """Prediction engine stats — including model load status."""
    return _get_ace()._predictor.stats()


@app.post("/ml/model/load")
async def load_ml_model(model_path: str):
    """Load an sklearn .joblib model into the prediction engine."""
    try:
        meta = _get_ace()._predictor.load_ml_model(model_path)
        return {"status": "loaded", "metadata": meta}
    except FileNotFoundError as exc:
        raise HTTPException(404, str(exc))
    except Exception as exc:
        raise HTTPException(500, f"Failed to load model: {exc}")


@app.post("/ml/model/train")
async def train_ml_model(X: list[list[float]], y: list[int], output_path: str):
    """
    Train a LogisticRegression on labeled data.
    Produces a .joblib model file + .meta.json metadata.
    X: list of feature vectors (from _features_to_vector)
    y: binary labels (1 = escalation likely)
    """
    try:
        meta = _get_ace()._predictor.train_model(X, y, output_path)
        return {"status": "trained", "metadata": meta}
    except ValueError as exc:
        raise HTTPException(400, str(exc))
    except Exception as exc:
        raise HTTPException(500, f"Training failed: {exc}")
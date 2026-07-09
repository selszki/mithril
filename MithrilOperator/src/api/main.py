"""
MITHRIL Operator — Unified API
Single control plane for all MITHRIL products.
"""
import os
from fastapi import FastAPI, HTTPException, Header, Query
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from core.alerter import create_alert, get_alerts, get_alert_stats, deduplicate
from core.models import AlertCreate, AlertSource, AlertSeverity, Product, AlertStatus, AlertUpdate
from pipeline.rules_engine import evaluate_rule, process_alert_through_rules, list_rules, delete_rule, create_rule
from webhook.dispatcher import WebhookDispatcher
from auth.product_registry import verify_api_key

_dispatcher = WebhookDispatcher()

@asynccontextmanager
async def lifespan(app: FastAPI):
    print("[Operator] Starting MITHRIL Operator unified control plane...")
    yield
    print("[Operator] Shutdown.")

app = FastAPI(title="MITHRIL Operator API", version="0.1.0",
    description="Unified control plane for all MITHRIL security products",
    lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

@app.get("/health")
async def health():
    return {"status": "ok", "service": "mithril-operator", "version": "0.1.0"}

@app.get("/products")
async def list_products():
    return {"products": [p.value for p in Product]}

@app.post("/alerts")
async def ingest_alert(
    req: dict,
    x_api_key: str = Header(None),
    x_product_signature: str = Header(None),
):
    if not x_api_key:
        raise HTTPException(401, "Missing X-API-Key header")
    product = verify_api_key(x_api_key)
    if not product:
        raise HTTPException(401, "Invalid API key")
    user_id = product["user_id"]
    try:
        alert_data = AlertCreate(
            product=Product(req["product"]),
            source=AlertSource(req["source"]),
            severity=AlertSeverity(req["severity"]),
            title=req["title"],
            description=req["description"],
            raw=req.get("raw", {}),
            tags=req.get("tags", []),
        )
    except (KeyError, ValueError) as e:
        raise HTTPException(422, f"Invalid alert data: {e}")

    alert = create_alert(user_id, alert_data, signature=x_product_signature)
    triggered = process_alert_through_rules(alert)
    return {"alert_id": alert.id, "deduplicated": False, "rules_triggered": triggered}

@app.get("/alerts")
async def list_alerts(
    x_api_key: str = Header(None),
    product: str = Query(None),
    severity: str = Query(None),
    status: str = Query(None),
    limit: int = Query(100, le=500),
):
    user_id = _authenticate(x_api_key)
    return {"alerts": [a.model_dump(mode="json") for a in get_alerts(user_id, product=product and Product(product), severity=severity and AlertSeverity(severity), status=status and AlertStatus(status), limit=limit)]}

@app.get("/alerts/stats")
async def alert_stats(x_api_key: str = Header(None)):
    user_id = _authenticate(x_api_key)
    return get_alert_stats(user_id)

@app.patch("/alerts/{alert_id}")
async def update_alert(alert_id: str, update: AlertUpdate, x_api_key: str = Header(None)):
    user_id = _authenticate(x_api_key)
    from core.alerter import _alert_store
    if alert_id not in _alert_store or _alert_store[alert_id].user_id != user_id:
        raise HTTPException(404, "Alert not found")
    alert = _alert_store[alert_id]
    if update.status:
        alert.status = update.status
    if update.dismissed is not None:
        alert.dismissed = update.dismissed
    if update.severity:
        alert.severity = update.severity
    alert.updated_at = __import__("datetime").datetime.utcnow()
    return {"status": "ok", "alert_id": alert_id}

@app.post("/rules")
async def create_correlation_rule(req: dict, x_api_key: str = Header(None)):
    user_id = _authenticate(x_api_key)
    rule = create_rule(
        user_id=user_id,
        name=req["name"],
        description=req.get("description", ""),
        conditions=req["conditions"],
        severity=AlertSeverity(req["severity"]),
        action=req.get("action", "CREATE_LINKED_ALERT"),
    )
    return {"rule_id": rule.id, "status": "created"}

@app.get("/rules")
async def get_rules(x_api_key: str = Header(None)):
    user_id = _authenticate(x_api_key)
    return {"rules": [r.model_dump() for r in list_rules(user_id)]}

@app.delete("/rules/{rule_id}")
async def remove_rule(rule_id: str, x_api_key: str = Header(None)):
    user_id = _authenticate(x_api_key)
    deleted = delete_rule(user_id, rule_id)
    if not deleted:
        raise HTTPException(404, "Rule not found")
    return {"status": "deleted"}

@app.post("/channels")
async def add_channel(req: dict, x_api_key: str = Header(None)):
    user_id = _authenticate(x_api_key)
    channel_id = f"ch-{user_id[:8]}-{req['channel']}"
    return {"channel_id": channel_id, "status": "configured"}

def _authenticate(x_api_key: str) -> str:
    product = verify_api_key(x_api_key)
    if not product:
        raise HTTPException(401, "Invalid API key")
    return product["user_id"]

if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8020))
    uvicorn.run(app, host="0.0.0.0", port=port)

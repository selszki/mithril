"""
Product Registry Manager — manages product registrations and runtime health.
"""
from __future__ import annotations
import os
import httpx
from datetime import datetime

from shared.models import (
    ProductRegistration, ProductStatus, ProductTier, DeploymentMode
)

# Base product catalog (mirrors MithrilUnifiedIdentity product_registry)
BASE_PRODUCTS: dict[str, dict] = {
    "ghostout":      {"name": "GhostOut",        "tier": "plus",  "description": "Privacy erasure and data broker removal"},
    "codehunter":    {"name": "CodeHunter",      "tier": "plus",  "description": "AI-powered bug bounty intelligence"},
    "argus":         {"name": "Argus",           "tier": "plus",  "description": "Security intelligence platform"},
    "passkeyvault":  {"name": "PasskeyVault",    "tier": "plus",  "description": "Zero-knowledge passkey password manager"},
    "redflag":       {"name": "RedFlag",         "tier": "free",  "description": "Real-time threat exposure monitor"},
    "threatscan":    {"name": "ThreatScan",      "tier": "free",  "description": "5-layer pre-execution file scanner"},
    "warden":        {"name": "Warden",          "tier": "plus",  "description": "Automated threat response engine"},
    "ciphergate":    {"name": "CipherGate",      "tier": "plus",  "description": "End-to-end encrypted communications"},
    "stealthroute":  {"name": "StealthRoute",    "tier": "free",  "description": "Decentralized VPN alternative"},
    "sentinel":      {"name": "Sentinel",        "tier": "free",  "description": "Privacy-first SIEM for small orgs"},
    "irongate":      {"name": "IronGate",        "tier": "plus",  "description": "Hardware security module emulator"},
    "platform":      {"name": "MITHRIL Platform","tier": "free",  "description": "Unified platform shell, API gateway, alert correlation"},
    "alert-correlation": {"name": "Alert Correlation Engine", "tier": "free", "description": "Cross-product alert deduplication and chaining"},
    "prediction":    {"name": "Prediction Engine", "tier": "plus", "description": "ML-based alert escalation prediction"},
}

SERVICE_URLS: dict[str, str] = {
    "redflag": os.getenv("REDFLAG_URL", "http://localhost:8001"),
    "ghostout": os.getenv("GHOSTOUT_URL", "http://localhost:8030"),
    "codehunter": os.getenv("CODEHUNTER_URL", "http://localhost:8766"),
    "threatscan": os.getenv("THREATSCAN_URL", "http://localhost:8765"),
    "sentinel": os.getenv("SENTINEL_URL", "http://localhost:8002"),
    "argus": os.getenv("ARGUS_URL", "http://localhost:8003"),
    "stealthroute": os.getenv("STEALTHROUTE_URL", "http://localhost:8004"),
    "warden": os.getenv("WARDEN_URL", "http://localhost:8005"),
    "ciphergate": os.getenv("CIPHERGATE_URL", "http://localhost:8006"),
    "passkeyvault": os.getenv("PASSKEYVAULT_URL", "http://localhost:8007"),
    "irongate": os.getenv("IRONGATE_URL", "http://localhost:8008"),
}

CORRELATION_PRODUCTS: set[str] = {
    "redflag", "ghostout", "sentinel", "argus", "codehunter", "warden"
}


class ProductRegistryManager:

    def __init__(self):
        self._registrations: dict[str, ProductRegistration] = {}
        for pid, meta in BASE_PRODUCTS.items():
            self._registrations[pid] = ProductRegistration(
                product_id=pid,
                name=meta["name"],
                tier=ProductTier(meta["tier"]),
                api_base=SERVICE_URLS.get(pid, ""),
                description=meta["description"],
                alert_sources=[],
                cross_product_correlation=pid in CORRELATION_PRODUCTS,
            )

    def register(self, reg: ProductRegistration) -> None:
        self._registrations[reg.product_id] = reg

    def get_product(self, product_id: str) -> dict | None:
        reg = self._registrations.get(product_id)
        return reg.model_dump() if reg else None

    def list_products_full(self) -> list[dict]:
        return [r.model_dump() for r in self._registrations.values()]

    async def get_product_status(self, product_id: str) -> ProductStatus:
        base_url = SERVICE_URLS.get(product_id)
        if not base_url:
            return ProductStatus(
                product_id=product_id, status="unknown", version="",
                last_heartbeat=datetime.utcnow(),
                error_message="No service URL configured",
            )
        try:
            async with httpx.AsyncClient(timeout=5.0) as client:
                resp = await client.get(f"{base_url}/health")
                if resp.status_code == 200:
                    data = resp.json()
                    return ProductStatus(
                        product_id=product_id, status="online",
                        version=data.get("version", "unknown"),
                        last_heartbeat=datetime.utcnow(),
                        latency_ms=data.get("latency_ms"),
                    )
                return ProductStatus(
                    product_id=product_id, status="degraded", version="",
                    last_heartbeat=datetime.utcnow(),
                    error_message=f"HTTP {resp.status_code}",
                )
        except httpx.ConnectError:
            return ProductStatus(
                product_id=product_id, status="offline", version="",
                last_heartbeat=datetime.utcnow(),
                error_message="Connection refused",
            )
        except Exception as exc:
            return ProductStatus(
                product_id=product_id, status="unknown", version="",
                last_heartbeat=datetime.utcnow(),
                error_message=str(exc),
            )

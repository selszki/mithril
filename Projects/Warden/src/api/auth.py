"""
Warden API Key Auth Layer
All endpoints (except /health) require X-API-Key header.
"""
from __future__ import annotations

import os
import hmac

from fastapi import HTTPException, Header, Depends
from pydantic import BaseModel


_API_KEY = os.environ.get("WARDEN_API_KEY", os.environ.get("MITHRIL_API_KEY", ""))


def get_api_key(
    x_api_key: str = Header(None, alias="x-api-key"),
) -> str:
    """FastAPI Depends() — validates X-API-Key or raises 401/503."""
    if not _API_KEY:
        raise HTTPException(503, {
            "error": "auth_not_configured",
            "message": "WARDEN_API_KEY / MITHRIL_API_KEY is not set — cannot verify requests.",
        })
    if not hmac.compare_digest(x_api_key or "", _API_KEY):
        raise HTTPException(401, {"error": "unauthorized", "message": "Invalid X-API-Key"})
    return x_api_key

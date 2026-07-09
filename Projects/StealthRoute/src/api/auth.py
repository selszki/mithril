"""
StealthRoute API Key Auth Layer
Supports both X-API-Key (external/SSO) and X-Mesh-Secret (node-to-node).
"""
from __future__ import annotations

import os
import hmac

from fastapi import HTTPException, Header, Depends
from pydantic import BaseModel


class AuthenticatedIdentity(BaseModel):
    """Returned by _authenticate() on success."""
    identity: str  # "api_key" or "mesh_secret"


_API_KEY = os.environ.get("STEALTH_API_KEY", os.environ.get("MITHRIL_API_KEY", ""))
_MESH_SECRET = os.environ.get("STEALTH_MESH_SECRET", "")


def _require_api_key(x_api_key: str = Header(None, alias="x-api-key")) -> str:
    """Validate X-API-Key. Raises 401/503. Returns the key on success."""
    if not _API_KEY:
        raise HTTPException(503, {
            "error": "auth_not_configured",
            "message": "STEALTH_API_KEY / MITHRIL_API_KEY is not set — cannot verify requests.",
        })
    if not hmac.compare_digest(x_api_key or "", _API_KEY):
        raise HTTPException(401, {"error": "unauthorized", "message": "Invalid X-API-Key"})
    return x_api_key


def _require_mesh_secret(x_mesh_secret: str = Header(None, alias="x-mesh-secret")) -> str:
    """Validate X-Mesh-Secret. Raises 401/503. Returns the secret on success."""
    if not _MESH_SECRET:
        raise HTTPException(503, {
            "error": "auth_not_configured",
            "message": "STEALTH_MESH_SECRET is not set on this node — cannot verify requests.",
            "hint": "Set STEALTH_MESH_SECRET in the node's environment.",
        })
    if not hmac.compare_digest(x_mesh_secret or "", _MESH_SECRET):
        raise HTTPException(401, {"error": "unauthorized", "message": "Invalid X-Mesh-Secret"})
    return x_mesh_secret


def _require_auth(
    x_api_key: str = Header(None, alias="x-api-key"),
    x_mesh_secret: str = Header(None, alias="x-mesh-secret"),
) -> AuthenticatedIdentity:
    """Accept either X-API-Key (external/SSO) or X-Mesh-Secret (node-to-node)."""
    if x_api_key:
        _require_api_key(x_api_key)
        return AuthenticatedIdentity(identity="api_key")
    if x_mesh_secret:
        _require_mesh_secret(x_mesh_secret)
        return AuthenticatedIdentity(identity="mesh_secret")
    raise HTTPException(401, {
        "error": "unauthorized",
        "message": "Missing X-API-Key or X-Mesh-Secret header",
    })


def get_api_key() -> str:
    """FastAPI Depends() — validates X-API-Key or raises 503/401."""
    return _require_api_key()


def get_mesh_secret() -> str:
    """FastAPI Depends() — validates X-Mesh-Secret or raises 503/401."""
    return _require_mesh_secret()


def authenticate() -> AuthenticatedIdentity:
    """FastAPI Depends() — validates either auth method."""
    return _require_auth()

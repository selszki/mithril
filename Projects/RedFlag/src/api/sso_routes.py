#!/usr/bin/env python3
"""
SSO Auth Routes — login and callback endpoints for Mithril Unified Identity SSO.
"""
import os, secrets, hashlib, time
from datetime import datetime, timezone
from typing import Optional
from fastapi import APIRouter, HTTPException, Query, Header, Request
from fastapi.responses import JSONResponse, RedirectResponse
from pydantic import BaseModel

from api.sso_client import (
    get_providers, check_status, build_authorize_url,
    validate_sso_token, exchange_sso_token, AuthUser,
)
from api.auth import create_key, validate_key, KeyScope


router = APIRouter(prefix="/auth/sso", tags=["SSO Authentication"])


# ── Discovery ──────────────────────────────────────────────────────────────────
@router.get("/providers")
async def list_providers():
    """List available SSO providers and their configuration status."""
    return {
        "providers": [p.model_dump() for p in get_providers()],
        "sso_configured": check_status()["configured"],
    }


@router.get("/status")
async def sso_status():
    """Check SSO provider reachability and configuration."""
    return check_status()


# ── Authorization Flow ─────────────────────────────────────────────────────────
class AuthorizeRequest(BaseModel):
    provider: str
    redirect_uri: Optional[str] = None


@router.get("/authorize")
async def authorize(
    provider: str = Query(...),
    redirect_uri: str = Query(""),
    state: str = Query(""),
):
    """
    Redirect to SSO provider for authentication.

    Args:
        provider: SSO provider id (github, google, discord, apple, linkedin)
        redirect_uri: URI to redirect back to after SSO completes
        state: Random state parameter for CSRF protection
    """
    from api.sso_client import SSO_PROVIDERS
    if provider not in SSO_PROVIDERS:
        raise HTTPException(400, f"Unknown provider '{provider}'. Available: {SSO_PROVIDERS}")

    if not redirect_uri:
        redirect_uri = "http://localhost:8020/auth/sso/callback"

    # Generate state for CSRF protection if not provided
    if not state:
        state = secrets.token_urlsafe(32)

    url = build_authorize_url(provider, redirect_uri, state)
    return RedirectResponse(url, status_code=302)


# ── Callback + Token Exchange ──────────────────────────────────────────────────
class TokenRequest(BaseModel):
    token: str
    provider: Optional[str] = None


@router.post("/token")
async def exchange_token(body: TokenRequest):
    """
    Exchange an SSO JWT token for a RedFlag API key.

    This is used after the SSO callback redirects back to RedFlag with a JWT.
    The JWT is validated against the SSO provider's public key or shared secret,
    then a RedFlag API key is issued so the user can call the RedFlag API.
    """
    result = exchange_sso_token(body.token)
    if not result:
        raise HTTPException(401, {
            "error": "invalid_sso_token",
            "message": "SSO token is invalid or expired",
        })
    return {
        "status": "authenticated",
        "access_token": result.access_token,
        "refresh_token": result.refresh_token,
        "expires_in": result.expires_in,
        "token_type": result.token_type,
        "user": {
            "user_id": result.user_id,
            "email": result.email,
            "tier": result.tier,
        },
    }


@router.post("/token/validate")
async def validate_token(token: str):
    """Validate an SSO token without exchanging it."""
    claims = validate_sso_token(token)
    if not claims:
        raise HTTPException(401, {"error": "invalid_token", "message": "Token invalid or expired"})
    return {
        "valid": True,
        "user_id": claims.get("sub"),
        "email": claims.get("email"),
        "tier": claims.get("tier", "free"),
        "products": claims.get("products", []),
        "expires_at": claims.get("exp"),
    }


# ── Product Registration ────────────────────────────────────────────────────────
@router.get("/products")
async def list_sso_products():
    """
    List all products registered in the SSO product registry.
    RedFlag queries this to discover other products the user has access to.
    """
    try:
        import httpx
        status = check_status()
        if not status.get("reachable"):
            return {"products": [], "error": "SSO provider unreachable"}

        resp = httpx.get(f"{status['sso_url'].rstrip('/')}/auth/products", timeout=5)
        if resp.status_code == 200:
            return resp.json()
        return {"products": [], "error": f"SSO returned {resp.status_code}"}
    except Exception as e:
        return {"products": [], "error": str(e)}


if __name__ == "__main__":
    import uvicorn
    from fastapi import FastAPI
    app = FastAPI()
    app.include_router(router)
    uvicorn.run(app, host="0.0.0.0", port=8021)
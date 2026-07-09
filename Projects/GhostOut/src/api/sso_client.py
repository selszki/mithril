#!/usr/bin/env python3
"""
GhostOut SSO Client — integration with Mithril Unified Identity SSO provider.

Provides OAuth2-like SSO login flow:
  1. GET /auth/sso/authorize  → redirect to SSO provider
  2. GET /auth/sso/callback   → SSO provider redirects here with JWT token
  3. GET /auth/sso/providers  → list configured SSO providers
  4. GET /auth/sso/status     → check if SSO is configured and reachable

Supports both API key auth and SSO JWT auth (Bearer token) on endpoints.
"""
import os, httpx, jwt
from datetime import datetime, timezone
from typing import Optional
from fastapi import HTTPException, Query, Header
from pydantic import BaseModel


SSO_URL = os.environ.get("MITHRIL_SSO_URL", "http://localhost:8040")
JWT_SECRET = os.environ.get("JWT_SECRET", "")
SSO_PROVIDERS = ["github", "google", "discord", "apple", "linkedin"]


class SSOProviderInfo(BaseModel):
    id: str
    name: str
    icon: str
    configured: bool


class SSOTokenResponse(BaseModel):
    access_token: str
    refresh_token: str
    expires_in: int
    token_type: str = "Bearer"
    user_id: str
    email: str
    tier: str


def is_configured() -> bool:
    """Check if SSO is configured (SSO_URL is set and reachable)."""
    return bool(SSO_URL and SSO_URL != "http://localhost:8040")


def get_providers() -> list[SSOProviderInfo]:
    icons = {"github": "🐙", "google": "🔵", "discord": "🎮", "apple": "🍎", "linkedin": "💼"}
    names = {"github": "GitHub", "google": "Google", "discord": "Discord", "apple": "Apple", "linkedin": "LinkedIn"}
    configured = is_configured()
    return [
        SSOProviderInfo(id=p, name=names[p], icon=icons[p], configured=configured)
        for p in SSO_PROVIDERS
    ]


def check_status() -> dict:
    info = {
        "configured": is_configured(),
        "sso_url": SSO_URL,
        "providers": [p.id for p in get_providers()],
    }
    if not info["configured"]:
        info["status"] = "not_configured"
        info["message"] = "MITHRIL_SSO_URL not set — set it to enable SSO login"
        return info

    try:
        resp = httpx.get(f"{SSO_URL.rstrip('/')}/health", timeout=5)
        info["status"] = "ok" if resp.status_code == 200 else "degraded"
        info["sso_version"] = resp.json().get("version", "unknown") if resp.status_code == 200 else None
        info["reachable"] = True
    except httpx.ConnectError:
        info["status"] = "unreachable"
        info["reachable"] = False
        info["message"] = f"Cannot reach SSO provider at {SSO_URL}"
    except httpx.TimeoutException:
        info["status"] = "timeout"
        info["reachable"] = False
        info["message"] = f"SSO provider at {SSO_URL} timed out"
    except Exception as e:
        info["status"] = "error"
        info["reachable"] = False
        info["message"] = str(e)

    return info


def build_authorize_url(provider: str, redirect_uri: str, state: str) -> str:
    return f"{SSO_URL.rstrip('/')}/auth/oauth2/authorize?provider={provider}&redirect_uri={redirect_uri}&state={state}"


def validate_sso_token(token: str) -> Optional[dict]:
    """
    Validate an SSO-issued JWT and return the claims.
    Returns None if invalid, expired, or issuer mismatch.
    """
    if not JWT_SECRET:
        return None
    try:
        claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256", "ES256"], options={"verify_exp": True})
        acceptable_issuers = {"auth.mithril.security", "mithril", SSO_URL.rstrip("/")}
        if claims.get("iss") not in acceptable_issuers:
            return None
        return claims
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


def exchange_sso_token(sso_token: str) -> Optional[SSOTokenResponse]:
    """
    Exchange an SSO JWT for a GhostOut API key.
    Validates the SSO token, then creates/returns a GhostOut API key for the user.
    """
    claims = validate_sso_token(sso_token)
    if not claims:
        return None

    user_id = claims.get("sub", "")
    email = claims.get("email", "")
    tier = claims.get("tier", "free")

    if not email:
        return None

    from api.main import _create_key
    result = _create_key(
        user_email=email,
        name=f"SSO session ({user_id[:8]})",
    )
    if result.get("status") != "created":
        return None

    return SSOTokenResponse(
        access_token=result["full_key"],
        refresh_token=f"go_refresh_{user_id}",
        expires_in=86400 * 30,
        user_id=user_id,
        email=email,
        tier=tier,
    )


class AuthUser(BaseModel):
    user_id: str
    email: str
    tier: str = "free"
    source: str  # "api_key" or "sso"
    scopes: list[str] = []


def get_auth_user(
    authorization: Optional[str] = Header(None, alias="Authorization"),
    x_api_key: Optional[str] = Header(None, alias="X-API-Key"),
) -> AuthUser:
    """
    Unified auth — try API key first, then SSO Bearer token.
    Use this as a FastAPI dependency on endpoints that support both auth methods.
    """
    # Try API key first
    if x_api_key:
        from api.main import _verify_api_key
        user = _verify_api_key(x_api_key)
        if user:
            return AuthUser(
                user_id=user,
                email=user,
                tier="free",
                source="api_key",
                scopes=["read", "write"],
            )

    # Try Bearer token (SSO JWT)
    if authorization and authorization.startswith("Bearer "):
        token = authorization[7:]
        claims = validate_sso_token(token)
        if claims:
            return AuthUser(
                user_id=claims.get("sub", ""),
                email=claims.get("email", ""),
                tier=claims.get("tier", "free"),
                source="sso",
                scopes=claims.get("scopes", ["read", "write"]),
            )

    raise HTTPException(401, {
        "error": "unauthenticated",
        "message": "Provide X-API-Key header or Authorization: Bearer <SSO JWT>",
    })


if __name__ == "__main__":
    print("=== GhostOut SSO Client ===")
    print(f"SSO_URL: {SSO_URL}")
    print(f"Configured: {is_configured()}")
    print(f"Providers: {[p.id for p in get_providers()]}")
    print(f"Status: {check_status()}")

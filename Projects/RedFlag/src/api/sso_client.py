#!/usr/bin/env python3
"""
SSO Client — RedFlag integration with Mithril Unified Identity SSO provider.

Provides OAuth2-like SSO login flow:
  1. GET /auth/sso/authorize  → redirect to SSO provider
  2. GET /auth/sso/callback   → SSO provider redirects here with JWT token
  3. GET /auth/sso/providers  → list configured SSO providers
  4. GET /auth/sso/status     → check if SSO is configured and reachable

Supports both API key auth and SSO JWT auth (Bearer token) on endpoints that
accept the X-API-Key header — set Authorization: Bearer <SSO JWT> for SSO users.
"""
import os, httpx, jwt
from datetime import datetime, timezone, timedelta
from typing import Optional
from fastapi import HTTPException, Query, Header
from pydantic import BaseModel
from logging_config import get_logger
log = get_logger("api.sso")


# ── Config ─────────────────────────────────────────────────────────────────────
SSO_URL = os.environ.get("SSO_URL", os.environ.get("MITHRIL_SSO_URL", "http://localhost:8080"))
JWT_SECRET = os.environ.get("SSO_JWT_SECRET", os.environ.get("JWT_SECRET", "dev-secret-change-in-production"))
SSO_PROVIDERS = ["github", "google", "discord", "apple", "linkedin"]
REDFLAG_ISSUER = "redflag"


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


# ── Discovery ──────────────────────────────────────────────────────────────────
def is_configured() -> bool:
    """Check if SSO is configured (at minimum, SSO_URL is set and reachable)."""
    return bool(SSO_URL and SSO_URL != "http://localhost:8080")


def get_providers() -> list[SSOProviderInfo]:
    """Return list of SSO providers with their configuration status."""
    icons = {
        "github": "🐙",
        "google": "🔵",
        "discord": "🎮",
        "apple": "🍎",
        "linkedin": "💼",
    }
    names = {
        "github": "GitHub",
        "google": "Google",
        "discord": "Discord",
        "apple": "Apple",
        "linkedin": "LinkedIn",
    }
    configured = is_configured()
    return [
        SSOProviderInfo(id=p, name=names[p], icon=icons[p], configured=configured)
        for p in SSO_PROVIDERS
    ]


def check_status() -> dict:
    """Check SSO provider reachability and configuration status."""
    info = {
        "configured": is_configured(),
        "sso_url": SSO_URL,
        "providers": [p.id for p in get_providers()],
    }
    if not info["configured"]:
        info["status"] = "not_configured"
        info["message"] = "SSO_URL not set — set SSO_URL env var to enable SSO login"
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


# ── Authorization URL Builder ───────────────────────────────────────────────────
def build_authorize_url(provider: str, redirect_uri: str, state: str) -> str:
    """Build SSO provider authorization URL."""
    return f"{SSO_URL.rstrip('/')}/auth/oauth2/authorize?provider={provider}&redirect_uri={redirect_uri}&state={state}"


# ── Token Validation ───────────────────────────────────────────────────────────
def validate_sso_token(token: str) -> Optional[dict]:
    """
    Validate an SSO-issued JWT and return the claims.
    Returns None if invalid, expired, or issuer mismatch.
    """
    try:
        claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256"], options={"verify_exp": True})
        # Accept tokens from auth.mithril.security or the configured SSO_URL
        acceptable_issuers = {"auth.mithril.security", SSO_URL.rstrip("/")}
        if claims.get("iss") not in acceptable_issuers:
            return None
        return claims
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


# ── Token Exchange (SSO → RedFlag) ─────────────────────────────────────────────
def exchange_sso_token(sso_token: str) -> Optional[SSOTokenResponse]:
    """
    Exchange an SSO JWT for a RedFlag API key.
    Validates the SSO token, then creates/returns a RedFlag API key for the user.

    This allows SSO users to authenticate with RedFlag using their Mithril SSO JWT
    instead of needing a separate RedFlag API key.
    """
    claims = validate_sso_token(sso_token)
    if not claims:
        return None

    user_id = claims.get("sub", "")
    email = claims.get("email", "")
    tier = claims.get("tier", "free")

    if not email:
        return None

    # Create a RedFlag API key for this SSO user
    from api.auth import create_key, KeyScope as RFKeyScope
    result = create_key(
        user_email=email,
        name=f"SSO session ({user_id[:8]})",
        scopes=[RFKeyScope.READ, RFKeyScope.WRITE],
        rate_limit=60,
    )

    if result.get("status") != "created":
        return None

    return SSOTokenResponse(
        access_token=result["full_key"],
        refresh_token=f"rf_refresh_{user_id}",  # SSO users don't use refresh tokens
        expires_in=86400 * 30,  # 30 days for SSO-derived keys
        user_id=user_id,
        email=email,
        tier=tier,
    )


# ── Auth Dependency (supports SSO Bearer or API key) ───────────────────────────
class AuthUser(BaseModel):
    """Unified auth user — from either API key or SSO JWT."""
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

    Returns AuthUser or raises HTTPException.
    """
    # Try API key first
    if x_api_key:
        from api.auth import validate_key
        key = validate_key(x_api_key)
        if key:
            return AuthUser(
                user_id=key.user_email,
                email=key.user_email,
                tier="free",
                source="api_key",
                scopes=[s.value for s in key.scopes],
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


def require_api_key(x_api_key: str = Header(None)) -> str:
    """Require a valid API key — rejects SSO Bearer tokens."""
    if not x_api_key:
        raise HTTPException(401, {"error": "missing_api_key", "message": "X-API-Key required"})
    from api.auth import validate_key
    key = validate_key(x_api_key)
    if not key:
        raise HTTPException(401, {"error": "invalid_api_key", "message": "Invalid or revoked API key"})
    return x_api_key


if __name__ == "__main__":
    print("=== RedFlag SSO Client ===")
    print(f"SSO_URL: {SSO_URL}")
    print(f"Configured: {is_configured()}")
    print(f"Providers: {[p.id for p in get_providers()]}")
    status = check_status()
    print(f"Status: {status}")
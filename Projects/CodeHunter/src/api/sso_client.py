#!/usr/bin/env python3
"""
CodeHunter SSO Client — integration with Mithril Unified Identity SSO provider.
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
    info = {"configured": is_configured(), "sso_url": SSO_URL, "providers": [p.id for p in get_providers()]}
    if not info["configured"]:
        info["status"] = "not_configured"
        info["message"] = "MITHRIL_SSO_URL not set"
        return info

    try:
        resp = httpx.get(f"{SSO_URL.rstrip('/')}/health", timeout=5)
        info["status"] = "ok" if resp.status_code == 200 else "degraded"
        info["reachable"] = True
    except httpx.ConnectError:
        info["status"] = "unreachable"; info["reachable"] = False
        info["message"] = f"Cannot reach SSO at {SSO_URL}"
    except httpx.TimeoutException:
        info["status"] = "timeout"; info["reachable"] = False
        info["message"] = f"SSO at {SSO_URL} timed out"
    except Exception as e:
        info["status"] = "error"; info["reachable"] = False
        info["message"] = str(e)
    return info


def build_authorize_url(provider: str, redirect_uri: str, state: str) -> str:
    return f"{SSO_URL.rstrip('/')}/auth/oauth2/authorize?provider={provider}&redirect_uri={redirect_uri}&state={state}"


def validate_sso_token(token: str) -> Optional[dict]:
    if not JWT_SECRET:
        return None
    try:
        claims = jwt.decode(token, JWT_SECRET, algorithms=["HS256", "ES256"], options={"verify_exp": True})
        if claims.get("iss") not in {"auth.mithril.security", "mithril", SSO_URL.rstrip("/")}:
            return None
        return claims
    except (jwt.ExpiredSignatureError, jwt.InvalidTokenError):
        return None


def exchange_sso_token(sso_token: str) -> Optional[SSOTokenResponse]:
    claims = validate_sso_token(sso_token)
    if not claims:
        return None

    user_id = claims.get("sub", "")
    email = claims.get("email", "")
    tier = claims.get("tier", "free")
    if not email:
        return None

    # Create CodeHunter API token (stored in Redis/MySQL, not as bcrypt hash)
    from backend.auth import create_api_token
    result = create_api_token(email, f"SSO session ({user_id[:8]})")
    if not result:
        return None

    return SSOTokenResponse(
        access_token=result,
        refresh_token=f"ch_refresh_{user_id}",
        expires_in=86400 * 30,
        user_id=user_id, email=email, tier=tier,
    )


if __name__ == "__main__":
    print("=== CodeHunter SSO Client ===")
    print(f"SSO_URL: {SSO_URL}")
    print(f"Configured: {is_configured()}")
    print(f"Providers: {[p.id for p in get_providers()]}")
    print(f"Status: {check_status()}")
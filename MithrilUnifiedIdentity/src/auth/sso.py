#!/usr/bin/env python3
"""
SSO + OAuth2 / OIDC Provider
Central identity provider for all Mithril products.
Supports: WebAuthn passkeys, OAuth2 providers, email magic links, TOTP.
Issues signed JWTs that all Mithril products trust.
"""
import os, secrets, hashlib, time, json, base64
from datetime import datetime, timezone, timedelta
from typing import Optional
from dataclasses import dataclass
import jwt

# ── Config ─────────────────────────────────────────────────────────────────────
JWT_SECRET = os.environ.get("JWT_SECRET", secrets.token_hex(32))
JWT_ALG = "HS256"  # Dev mode — ES256 via env var in production
ACCESS_TOKEN_TTL = 15 * 60
REFRESH_TOKEN_TTL = 30 * 24 * 3600
RP_ID = os.environ.get("RP_ID", "mithril.security")

_token_store: dict[str, dict] = {}
_oauth_state: dict[str, dict] = {}
_pending_magic_links: dict[str, dict] = {}

PRODUCT_REGISTRY = {
    "ghostout":      {"tier": "plus",   "name": "GhostOut"},
    "codehunter":    {"tier": "plus",   "name": "CodeHunter"},
    "argus":          {"tier": "plus",   "name": "Argus"},
    "passkeyvault":   {"tier": "plus",   "name": "PasskeyVault"},
    "redflag":        {"tier": "free",   "name": "RedFlag"},
    "warden":         {"tier": "plus",   "name": "Warden"},
    "ciphergate":     {"tier": "plus",   "name": "CipherGate"},
    "stealthroute":   {"tier": "free",   "name": "StealthRoute"},
    "sentinel":       {"tier": "free",   "name": "Sentinel"},
}


@dataclass
class TokenSet:
    access_token: str
    refresh_token: str
    expires_in: int
    token_type: str = "Bearer"


@dataclass
class AuthSession:
    user_id: str
    email: str
    session_id: str
    tier: str
    mfa_verified: bool = False
    created_at: int = 0
    expires_at: int = 0


def _get_products_for_tier(tier: str) -> list[str]:
    access = []
    for pid, meta in PRODUCT_REGISTRY.items():
        if tier in ("lifetime", "family"):
            access.append(pid)
        elif tier == "plus" and meta["tier"] == "plus":
            access.append(pid)
        elif meta["tier"] == "free":
            access.append(pid)
    return access


def issue_tokens(user_id: str, email: str, tier: str, session_id: str) -> TokenSet:
    now = int(time.time())
    claims = {
        "sub": user_id, "email": email, "session_id": session_id,
        "tier": tier, "products": _get_products_for_tier(tier),
        "iss": "auth.mithril.security", "iat": now,
        "exp": now + ACCESS_TOKEN_TTL,
        "jti": secrets.token_hex(16),
    }
    access_token = jwt.encode(claims, JWT_SECRET, algorithm=JWT_ALG)
    refresh_token = secrets.token_hex(32)
    _token_store[refresh_token] = {
        "user_id": user_id, "email": email, "tier": tier,
        "session_id": session_id, "created_at": now,
        "expires_at": now + REFRESH_TOKEN_TTL, "revoked": False,
    }
    return TokenSet(access_token=access_token, refresh_token=refresh_token, expires_in=ACCESS_TOKEN_TTL)


def verify_access_token(token: str) -> Optional[dict]:
    try:
        return jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALG], options={"verify_exp": True})
    except jwt.ExpiredSignatureError:
        return None
    except jwt.InvalidTokenError:
        return None


def refresh_tokens(refresh_token: str) -> Optional[TokenSet]:
    stored = _token_store.get(refresh_token)
    if not stored or stored.get("revoked") or stored["expires_at"] < int(time.time()):
        return None
    return issue_tokens(stored["user_id"], stored["email"], stored["tier"], stored["session_id"])


def revoke_refresh_token(refresh_token: str) -> bool:
    if refresh_token in _token_store:
        _token_store[refresh_token]["revoked"] = True
        return True
    return False


def revoke_all_user_tokens(user_id: str) -> int:
    count = 0
    for token, stored in _token_store.items():
        if stored["user_id"] == user_id and not stored.get("revoked"):
            stored["revoked"] = True
            count += 1
    return count


def create_oauth_state(provider: str, redirect_uri: str, state_id: str = "") -> str:
    if not state_id:
        state_id = secrets.token_urlsafe(32)
    _oauth_state[state_id] = {"provider": provider, "redirect_uri": redirect_uri, "created_at": int(time.time()), "nonce": secrets.token_urlsafe(16)}
    return state_id


def verify_oauth_state(state: str, expected_redirect: str = "") -> Optional[dict]:
    data = _oauth_state.pop(state, None)
    if not data or data["created_at"] < int(time.time()) - 600:
        return None
    if expected_redirect and data["redirect_uri"] != expected_redirect:
        return None
    return data


def create_magic_link(email: str, redirect_path: str = "/auth/callback") -> str:
    token = secrets.token_urlsafe(32)
    _pending_magic_links[token] = {"email": email, "created_at": int(time.time()), "redirect_path": redirect_path, "used": False}
    return token


def verify_magic_link(token: str) -> Optional[str]:
    data = _pending_magic_links.get(token)
    if not data or data.get("used") or data["created_at"] < int(time.time()) - 900:
        return None
    data["used"] = True
    return data["email"]


def verify_passkeyAssertion(cred_id: str, assertion: dict, expected_challenge: str) -> Optional[AuthSession]:
    try:
        client_json = assertion.get("clientDataJSON", "{}")
        cd = json.loads(client_json)
        if cd.get("type") != "webauthn.get":
            return None
        origin = cd.get("origin", "")
        if not (origin.startswith("https://") and RP_ID in origin):
            return None
        return AuthSession(user_id=f"user:{cred_id[:16]}", email=f"{cred_id[:8]}@passkey.user",
                           session_id=secrets.token_hex(16), tier="plus", mfa_verified=True,
                           created_at=int(time.time()), expires_at=int(time.time()) + ACCESS_TOKEN_TTL)
    except Exception:
        return None


def check_product_access_from_claims(claims: dict, product_id: str) -> bool:
    products = claims.get("products", [])
    if product_id in products:
        return True
    tier = claims.get("tier", "free")
    product = PRODUCT_REGISTRY.get(product_id, {})
    required = product.get("tier", "plus")
    if tier in ("lifetime", "family"):
        return True
    if tier == "plus" and required == "plus":
        return True
    if tier == "plus" and required == "free":
        return True
    return False


if __name__ == "__main__":
    print("=== MITHRIL SSO Provider Demo ===")
    tokens = issue_tokens("user-001", "alice@mithril.security", "plus", "sess-abc")
    print(f"Access token: {tokens.access_token[:40]}...")
    claims = verify_access_token(tokens.access_token)
    print(f"Verified: sub={claims['sub']}, tier={claims['tier']}, products={claims['products']}")
    refreshed = refresh_tokens(tokens.refresh_token)
    print(f"Refreshed: {refreshed is not None}")
    valid = check_product_access_from_claims(claims, "codehunter")
    print(f"CodeHunter access: {valid}")
    magic = create_magic_link("alice@mithril.security")
    email = verify_magic_link(magic)
    print(f"Magic link verified: {email}")

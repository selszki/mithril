#!/usr/bin/env python3
"""
OAuth2/OIDC Provider — MITHRIL Unified Identity
Supports: GitHub, Google, Discord, Apple, LinkedIn
Delegates auth to provider, mints MITHRIL JWT tokens locally.
"""
import os, json, secrets, hashlib, time, base64
from dataclasses import dataclass, field
from typing import Optional
from urllib.parse import urlencode
import httpx

# ── Provider Config ──────────────────────────────────────────────
OAUTH_PROVIDERS = {
    "github": {
        "authorization_url": "https://github.com/login/oauth/authorize",
        "token_url": "https://github.com/login/oauth/access_token",
        "userinfo_url": "https://api.github.com/user",
        "scope": "read:user user:email",
        "client_id_env": "GITHUB_CLIENT_ID",
        "client_secret_env": "GITHUB_CLIENT_SECRET",
        "pkce": False,
        "extra_params": {"allow_signup": "true"},
    },
    "google": {
        "authorization_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url": "https://oauth2.googleapis.com/token",
        "userinfo_url": "https://www.googleapis.com/oauth2/v3/userinfo",
        "scope": "openid email profile",
        "client_id_env": "GOOGLE_CLIENT_ID",
        "client_secret_env": "GOOGLE_CLIENT_SECRET",
        "pkce": True,
        "extra_params": {},
    },
    "discord": {
        "authorization_url": "https://discord.com/api/oauth2/authorize",
        "token_url": "https://discord.com/api/oauth2/token",
        "userinfo_url": "https://discord.com/api/users/@me",
        "scope": "identify email",
        "client_id_env": "DISCORD_CLIENT_ID",
        "client_secret_env": "DISCORD_CLIENT_SECRET",
        "pkce": False,
        "extra_params": {},
    },
    "apple": {
        "authorization_url": "https://appleid.apple.com/auth/authorize",
        "token_url": "https://appleid.apple.com/auth/token",
        "userinfo_url": "https://appleid.apple.com/auth/userinfo",
        "scope": "email name",
        "client_id_env": "APPLE_CLIENT_ID",
        "client_secret_env": "APPLE_CLIENT_SECRET",
        "pkce": False,
        "extra_params": {},
    },
    "linkedin": {
        "authorization_url": "https://www.linkedin.com/oauth/v2/authorization",
        "token_url": "https://www.linkedin.com/oauth/v2/accessToken",
        "userinfo_url": "https://api.linkedin.com/v2/userinfo",
        "scope": "openid email profile",
        "client_id_env": "LINKEDIN_CLIENT_ID",
        "client_secret_env": "LINKEDIN_CLIENT_SECRET",
        "pkce": True,
        "extra_params": {},
    },
}

# In-memory store (replace with MySQL)
_auth_state_store: dict[str, dict] = {}
_pkce_store: dict[str, str] = {}
_linked_accounts: dict[str, list[dict]] = {}  # user_id -> list of linked OAuth accounts


@dataclass
class OAuthProvider:
    name: str
    client_id: str
    client_secret: str
    authorization_url: str
    token_url: str
    userinfo_url: str
    scope: str
    pkce: bool = False
    extra_params: dict = field(default_factory=dict)

    @classmethod
    def from_config(cls, provider_name: str) -> Optional["OAuthProvider"]:
        cfg = OAUTH_PROVIDERS.get(provider_name)
        if not cfg:
            return None
        client_id = os.environ.get(cfg["client_id_env"], "")
        client_secret = os.environ.get(cfg["client_secret_env"], "")
        if not client_id or not client_secret:
            return None
        return cls(
            name=provider_name,
            client_id=client_id,
            client_secret=client_secret,
            authorization_url=cfg["authorization_url"],
            token_url=cfg["token_url"],
            userinfo_url=cfg["userinfo_url"],
            scope=cfg["scope"],
            pkce=cfg["pkce"],
            extra_params=cfg["extra_params"],
        )


@dataclass
class OAuthUserInfo:
    provider: str
    provider_user_id: str
    email: str
    name: Optional[str] = None
    avatar_url: Optional[str] = None
    raw: dict = field(default_factory=dict)


def _generate_pkce():
    """Generate PKCE code_verifier and code_challenge."""
    code_verifier = secrets.token_urlsafe(64)
    import hashlib, base64
    challenge = base64.urlsafe_b64encode(
        hashlib.sha256(code_verifier.encode()).digest()
    ).rstrip(b"=").decode()
    return code_verifier, challenge


def build_authorization_url(provider_name: str, redirect_uri: str, state: str) -> tuple[str, Optional[str]]:
    """
    Build OAuth2 authorization URL.
    Returns (url, code_verifier) — code_verifier is None if PKCE not used.
    """
    provider = OAuthProvider.from_config(provider_name)
    if not provider:
        return "", None

    params = {
        "client_id": provider.client_id,
        "redirect_uri": redirect_uri,
        "scope": provider.scope,
        "response_type": "code",
        "state": state,
    }
    code_verifier = None
    if provider.pkce:
        code_verifier, challenge = _generate_pkce()
        params["code_challenge"] = challenge
        params["code_challenge_method"] = "S256"
        _pkce_store[state] = code_verifier
    params.update(provider.extra_params)

    url = f"{provider.authorization_url}?{urlencode(params)}"
    return url, code_verifier


def exchange_code(provider_name: str, code: str, redirect_uri: str, state: str, code_verifier: Optional[str] = None) -> Optional[dict]:
    """Exchange authorization code for access token."""
    provider = OAuthProvider.from_config(provider_name)
    if not provider:
        return None

    # Verify state
    stored_state = _auth_state_store.get(state)
    if not stored_state:
        return None

    # PKCE verification
    if code_verifier and _pkce_store.get(state) != code_verifier:
        return None

    data = {
        "client_id": provider.client_id,
        "client_secret": provider.client_secret,
        "code": code,
        "redirect_uri": redirect_uri,
        "grant_type": "authorization_code",
    }
    if code_verifier:
        data["code_verifier"] = code_verifier

    try:
        resp = httpx.post(provider.token_url, data=data, timeout=15)
        resp.raise_for_status()
        token_data = resp.json()
    except Exception:
        return None

    return token_data


def get_user_info(provider_name: str, access_token: str) -> Optional[OAuthUserInfo]:
    """Fetch user info from OAuth provider."""
    provider = OAuthProvider.from_config(provider_name)
    if not provider:
        return None

    try:
        headers = {"Authorization": f"Bearer {access_token}"}
        resp = httpx.get(provider.userinfo_url, headers=headers, timeout=15)
        resp.raise_for_status()
        raw = resp.json()
    except Exception:
        return None

    # Parse based on provider
    if provider_name == "github":
        email = next((e["email"] for e in raw.get("emails", []) if e.get("primary")), None) or raw.get("email", "")
        return OAuthUserInfo(
            provider="github",
            provider_user_id=str(raw["id"]),
            email=email,
            name=raw.get("name") or raw.get("login"),
            avatar_url=raw.get("avatar_url"),
            raw=raw,
        )
    elif provider_name == "google":
        return OAuthUserInfo(
            provider="google",
            provider_user_id=raw.get("sub", ""),
            email=raw.get("email", ""),
            name=raw.get("name"),
            avatar_url=raw.get("picture"),
            raw=raw,
        )
    elif provider_name == "discord":
        return OAuthUserInfo(
            provider="discord",
            provider_user_id=raw.get("id", ""),
            email=raw.get("email", ""),
            name=raw.get("username"),
            avatar_url=f"https://cdn.discordapp.com/avatars/{raw['id']}/{raw['avatar']}.png" if raw.get("avatar") else None,
            raw=raw,
        )
    else:
        return OAuthUserInfo(
            provider=provider_name,
            provider_user_id=raw.get("id", raw.get("sub", "")),
            email=raw.get("email", ""),
            name=raw.get("name"),
            avatar_url=raw.get("avatar") or raw.get("picture"),
            raw=raw,
        )


def link_oauth_account(user_id: str, oauth_info: OAuthUserInfo):
    """Link an OAuth account to an existing MITHRIL user."""
    if user_id not in _linked_accounts:
        _linked_accounts[user_id] = []
    # Avoid duplicates
    for acc in _linked_accounts[user_id]:
        if acc["provider"] == oauth_info.provider and acc["provider_user_id"] == oauth_info.provider_user_id:
            return
    _linked_accounts[user_id].append({
        "provider": oauth_info.provider,
        "provider_user_id": oauth_info.provider_user_id,
        "email": oauth_info.email,
        "name": oauth_info.name,
        "linked_at": int(time.time() * 1000),
    })


def get_linked_accounts(user_id: str) -> list[dict]:
    return _linked_accounts.get(user_id, [])


def unlink_oauth_account(user_id: str, provider: str) -> bool:
    if user_id not in _linked_accounts:
        return False
    before = len(_linked_accounts[user_id])
    _linked_accounts[user_id] = [
        a for a in _linked_accounts[user_id] if a["provider"] != provider
    ]
    return len(_linked_accounts[user_id]) < before


def initiate_oauth_flow(provider_name: str, redirect_uri: str) -> tuple[str, str]:
    """Start OAuth flow. Returns (authorization_url, state_token)."""
    state = secrets.token_urlsafe(32)
    _auth_state_store[state] = {
        "provider": provider_name,
        "redirect_uri": redirect_uri,
        "created_at": int(time.time() * 1000),
        "used": False,
    }
    url, code_verifier = build_authorization_url(provider_name, redirect_uri, state)
    return url, state


def complete_oauth_flow(state: str, code: str, code_verifier: Optional[str] = None) -> Optional[OAuthUserInfo]:
    """Complete OAuth flow. Returns OAuthUserInfo."""
    stored = _auth_state_store.get(state)
    if not stored or stored.get("used"):
        return None

    stored["used"] = True
    provider_name = stored["provider"]
    redirect_uri = stored["redirect_uri"]

    token_data = exchange_code(provider_name, code, redirect_uri, state, code_verifier)
    if not token_data:
        return None

    access_token = token_data.get("access_token")
    if not access_token:
        return None

    user_info = get_user_info(provider_name, access_token)
    return user_info


if __name__ == "__main__":
    print("=== OAuth2 Provider Demo ===")
    print(f"Supported: {list(OAUTH_PROVIDERS.keys())}")

    # Demo flow (without real OAuth tokens)
    state = secrets.token_urlsafe(32)
    url, pkce = build_authorization_url("google", "https://app.mithril.security/auth/callback", state)
    print(f"Auth URL (Google): {url[:80]}...")
    print(f"PKCE verifier stored: {state in _pkce_store if pkce else 'N/A (PKCE not used)'}")

    from auth.sso import issue_tokens, verify_access_token
    class FakeUserInfo:
        provider = "github"
        provider_user_id = "12345"
        email = "test@example.com"
        name = "Test User"
    info = FakeUserInfo()

    tokens = issue_tokens(
        f"github:{info.provider_user_id}",
        info.email,
        "free",
        f"oauth-{info.provider}",
    )
    claims = verify_access_token(tokens.access_token)
    print(f"Token issued: {claims['sub']}, tier={claims['tier']}")
    link_oauth_account(claims["sub"], info)
    print(f"Linked accounts: {len(get_linked_accounts(claims['sub']))}")
    print("OAuth2 provider ready")

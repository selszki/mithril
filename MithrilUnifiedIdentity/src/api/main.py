#!/usr/bin/env python3
"""
MITHRIL Unified Identity — FastAPI
OAuth2/OIDC + SAML + LDAP + Passkey + Session management.
"""
import os, time, secrets, base64, json
from fastapi import FastAPI, HTTPException, Header, Query
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager

from auth.sso import issue_tokens, verify_access_token, refresh_tokens, revoke_token
from auth.webauthn_fido2 import (
    create_credential, verify_assertion_simple, initiate_assertion,
    get_user_devices, remove_device, register_passkey_for_user,
    get_user_passkey_credentials
)
from auth.oauth2_providers import (
    initiate_oauth_flow, complete_oauth_flow, get_linked_accounts,
    unlink_oauth_account, OAUTH_PROVIDERS
)
from auth.saml_ldap import (
    initiate_saml_login, complete_saml_login, authenticate_ldap,
    configure_idp_metadata
)
from auth.session_manager import (
    get_user_session_info, revoke_all_sessions, revoke_session,
    get_login_history, record_login, record_logout
)
from auth.product_registry import (
    get_user_tier, get_product_access, list_products,
    verify_product_access, PRODUCT_TIERS
)
from billing.subscription import create_checkout_session, create_portal_session, process_webhook
from events.event_bus import publish_event, get_event_history, subscribe_to_events

MYSQL_CONFIG = {
    k: os.environ.get(f"MYSQL_{k.upper()}")
    for k in ("host", "port", "user", "password", "database")
}
MYSQL_CONFIG["port"] = int(os.environ.get("MYSQL_PORT", 3306))

_app_state: dict = {}
_active_products_cache: list = []


def _get_user(authorization: str = Header(None)) -> dict:
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Missing or invalid Authorization header")
    token = authorization[7:]
    try:
        claims = verify_access_token(token)
        return claims
    except Exception:
        raise HTTPException(401, "Invalid or expired token")


def _get_db():
    import mysql.connector
    kw = {k: v for k, v in MYSQL_CONFIG.items() if k != "database" and v}
    kw["database"] = MYSQL_CONFIG.get("database", "mithril_identity")
    return mysql.connector.connect(**kw)


@asynccontextmanager
async def lifespan(app: FastAPI):
    print("[MITHRIL Identity] Starting...")
    try:
        db = _get_db(); db.close()
        print("[MITHRIL Identity] MySQL connected")
    except Exception as e:
        print(f"[MITHRIL Identity] MySQL unavailable: {e} — using in-memory store")
    # Wire up event subscriptions
    subscribe_to_events("auth.login", _on_login_event)
    subscribe_to_events("auth.logout", _on_logout_event)
    yield
    print("[MITHRIL Identity] Shutting down...")


app = FastAPI(
    title="MITHRIL Unified Identity API",
    version="0.2.0",
    description="Unified identity: OAuth2, SAML, LDAP, Passkey, session + billing",
    lifespan=lifespan
)
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


# ── Helpers ──────────────────────────────────────────────────────────
def _user_id(email: str) -> str:
    import hashlib
    return hashlib.sha256(email.encode()).hexdigest()[:16]


def _on_login_event(event: dict):
    print(f"[EVENT] Login: {event.get('user_id')} via {event.get('method')}")


def _on_logout_event(event: dict):
    print(f"[EVENT] Logout: {event.get('user_id')}")


# ── Health ──────────────────────────────────────────────────────────
@app.get("/health")
async def health():
    try:
        db = _get_db(); db.close(); db_st = "ok"
    except Exception as e:
        db_st = f"error: {e}"
    return {"status": "ok" if db_st == "ok" else "degraded", "mysql": db_st, "version": "0.2.0"}


# ══════════════════════════════════════════════════════════════════════
# PASSKEY / WEBAUTHN
# ══════════════════════════════════════════════════════════════════════
@app.post("/auth/passkey/register/options")
async def passkey_register_options(email: str):
    from auth.webauthn_fido2 import build_attestation_options
    opts, challenge = build_attestation_options(email, _user_id(email))
    return {"options": opts, "challenge": challenge, "email": email}


@app.post("/auth/passkey/register")
async def passkey_register(email: str, credential: dict, challenge: str, device_name: str = "Unknown Device"):
    uid = _user_id(email)
    cred = create_credential(uid, email, device_name, credential)
    record_login(uid, email, "passkey", cred.cred_id)
    tokens = issue_tokens(uid, email, "free", cred.cred_id)
    return {"token": tokens.access_token, "refresh_token": tokens.refresh_token, "cred_id": cred.cred_id}


@app.post("/auth/passkey/login/options")
async def passkey_login_options(cred_id: str):
    opts, challenge = initiate_assertion(cred_id)
    return {"options": opts, "challenge": challenge, "cred_id": cred_id}


@app.post("/auth/passkey/login")
async def passkey_login(cred_id: str, assertion: dict, client_data_json: str):
    session = verify_assertion_simple(cred_id, {"clientDataJSON": client_data_json, "authenticatorData": assertion.get("authenticatorData", b"\x00" * 37)})
    if not session:
        raise HTTPException(401, "Invalid passkey assertion")
    record_login(session.user_id, session.email, "passkey", session.device_id)
    tokens = issue_tokens(session.user_id, session.email, "free", session.device_id)
    return {"token": tokens.access_token, "refresh_token": tokens.refresh_token}


# ══════════════════════════════════════════════════════════════════════
# OAUTH2 / OIDC
# ══════════════════════════════════════════════════════════════════════
@app.get("/auth/oauth/authorize")
async def oauth_authorize(provider: str = Query(...), redirect_uri: str = Query(...)):
    callback_url = os.environ.get("OAUTH_CALLBACK_BASE", "https://app.mithril.security/auth/oauth/callback")
    url, state = initiate_oauth_flow(provider, callback_url)
    return {"authorization_url": url, "state": state}


@app.post("/auth/oauth/callback")
async def oauth_callback(state: str, code: str, code_verifier: str = None):
    oauth_info = complete_oauth_flow(state, code, code_verifier)
    if not oauth_info:
        raise HTTPException(400, "OAuth flow failed")
    uid = f"oauth:{oauth_info.provider}:{oauth_info.provider_user_id}"
    record_login(uid, oauth_info.email, f"oauth_{oauth_info.provider}", "oauth")
    tokens = issue_tokens(uid, oauth_info.email, "free", f"oauth-{oauth_info.provider}")
    return {"token": tokens.access_token, "refresh_token": tokens.refresh_token, "email": oauth_info.email, "name": oauth_info.name}


@app.get("/auth/oauth/providers")
async def oauth_providers():
    return {
        "providers": [
            {"name": name, "configured": bool(OAuthProvider.from_config(name))}
            for name in OAUTH_PROVIDERS
        ]
    }


@app.get("/auth/oauth/linked")
async def oauth_linked(user: dict = Depends(_get_user)):
    return {"linked": get_linked_accounts(user["sub"])}


@app.delete("/auth/oauth/linked/{provider}")
async def oauth_unlink(provider: str, user: dict = Depends(_get_user)):
    ok = unlink_oauth_account(user["sub"], provider)
    if not ok:
        raise HTTPException(404, "Account not found")
    return {"status": "unlinked"}


# ══════════════════════════════════════════════════════════════════════
# SAML 2.0
# ══════════════════════════════════════════════════════════════════════
@app.post("/auth/saml/configure")
async def saml_configure(idp_name: str, idp_sso_url: str, idp_cert_pem: str = "", metadata_url: str = ""):
    configure_idp_metadata(idp_name, {"sso_url": idp_sso_url, "cert_pem": idp_cert_pem, "metadata_url": metadata_url})
    return {"status": "configured", "idp": idp_name}


@app.get("/auth/saml/login")
async def saml_login(idp: str = Query(...)):
    sp_entity_id = os.environ.get("SAML_SP_ENTITY_ID", "https://mithril.security/saml/metadata")
    acs_url = os.environ.get("SAML_ACS_URL", "https://app.mithril.security/auth/saml/acs")
    redirect_url, request_id = initiate_saml_login(idp, sp_entity_id, acs_url)
    if not redirect_url:
        raise HTTPException(400, f"IdP '{idp}' not configured")
    return {"redirect_url": redirect_url, "request_id": request_id}


@app.post("/auth/saml/acs")
async def saml_acs(saml_response: str = None, SAMLResponse: str = None):
    # Handle both field name variants
    raw = saml_response or SAMLResponse or ""
    if not raw:
        raise HTTPException(400, "Missing SAMLResponse")
    from auth.saml_ldap import _saml_sessions
    request_id = list(_saml_sessions.keys())[0] if _saml_sessions else ""
    assertion = complete_saml_login(request_id, raw)
    if not assertion:
        raise HTTPException(401, "SAML assertion invalid or expired")
    uid = f"saml:{assertion.issuer}:{assertion.name_id}"
    record_login(uid, assertion.email, "saml", assertion.session_index or "saml")
    tokens = issue_tokens(uid, assertion.email, "free", assertion.session_index or "saml")
    return {"token": tokens.access_token, "refresh_token": tokens.refresh_token, "email": assertion.email}


# ══════════════════════════════════════════════════════════════════════
# LDAP
# ══════════════════════════════════════════════════════════════════════
@app.post("/auth/ldap/login")
async def ldap_login(
    username: str,
    password: str,
    ldap_url: str = Query(...),
    bind_dn: str = Query(...),
    bind_password: str = Query(...),
    user_dn_template: str = Query(default="ou=users,dc=corp,dc=local")
):
    if not password:
        raise HTTPException(400, "Password required")
    user_info = authenticate_ldap(ldap_url, bind_dn, bind_password, user_dn_template, username, password)
    if not user_info:
        raise HTTPException(401, "Invalid LDAP credentials")
    uid = f"ldap:{username}"
    record_login(uid, user_info.email, "ldap", username)
    tokens = issue_tokens(uid, user_info.email, "free", f"ldap:{username}")
    return {"token": tokens.access_token, "refresh_token": tokens.refresh_token, "email": user_info.email, "name": user_info.name, "groups": user_info.groups}


# ══════════════════════════════════════════════════════════════════════
# MAGIC LINK
# ══════════════════════════════════════════════════════════════════════
_magic_links: dict = {}


@app.post("/auth/magic-link")
async def send_magic_link(email: str):
    token = secrets.token_urlsafe(32)
    _magic_links[token] = {"email": email, "created_at": int(time.time() * 1000), "used": False}
    # In production: send email with link
    magic_url = f"https://app.mithril.security/auth/magic/verify?token={token}"
    print(f"[MAGIC LINK] {email} -> {magic_url}")
    return {"status": "sent", "note": "In production, email is sent via configured mailer"}


@app.post("/auth/magic-link/verify")
async def verify_magic_link(token: str):
    link = _magic_links.get(token)
    if not link or link["used"]:
        raise HTTPException(400, "Invalid or expired magic link")
    link["used"] = True
    uid = _user_id(link["email"])
    record_login(uid, link["email"], "magic_link", "magic")
    tokens = issue_tokens(uid, link["email"], "free", "magic-link")
    return {"token": tokens.access_token, "refresh_token": tokens.refresh_token}


# ══════════════════════════════════════════════════════════════════════
# REFRESH + REVOKE
# ══════════════════════════════════════════════════════════════════════
@app.post("/auth/refresh")
async def refresh(refresh_token: str):
    tokens = refresh_tokens(refresh_token)
    return {"token": tokens.access_token, "refresh_token": tokens.refresh_token}


@app.post("/auth/logout")
async def logout(user: dict = Depends(_get_user)):
    revoke_all_sessions(user["sub"])
    record_logout(user["sub"])
    revoke_token(user.get("session_id", ""))
    return {"status": "logged_out"}


# ══════════════════════════════════════════════════════════════════════
# SESSION MANAGEMENT
# ══════════════════════════════════════════════════════════════════════
@app.get("/sessions")
async def list_sessions(user: dict = Depends(_get_user)):
    sessions = get_user_session_info(user["sub"])
    history = get_login_history(user["sub"], limit=10)
    return {"sessions": sessions, "history": history}


@app.delete("/sessions/{session_id}")
async def revoke_session_ep(session_id: str, user: dict = Depends(_get_user)):
    revoke_session(session_id, user["sub"])
    return {"status": "revoked"}


@app.delete("/sessions")
async def revoke_all_sessions_ep(user: dict = Depends(_get_user)):
    revoke_all_sessions(user["sub"])
    return {"status": "all_revoked"}


# ══════════════════════════════════════════════════════════════════════
# PRODUCTS + ACCESS
# ══════════════════════════════════════════════════════════════════════
@app.get("/products")
async def list_products_ep(user: dict = Depends(_get_user)):
    products = list_products()
    user_tier = get_user_tier(user["sub"])
    return {"products": [verify_product_access(p, user_tier) for p in products], "user_tier": user_tier}


@app.get("/products/{product_id}/access")
async def check_product_access(product_id: str, user: dict = Depends(_get_user)):
    access = get_product_access(user["sub"], product_id)
    return {"product_id": product_id, "has_access": access["has_access"], "tier_required": access.get("tier_required")}


@app.get("/me")
async def me(user: dict = Depends(_get_user)):
    tier = get_user_tier(user["sub"])
    sessions = get_user_session_info(user["sub"])
    return {
        "user_id": user["sub"],
        "email": user["email"],
        "tier": tier,
        "products": [p["id"] for p in list_products() if verify_product_access(p, tier)["has_access"]],
        "session_count": len(sessions),
    }


# ══════════════════════════════════════════════════════════════════════
# BILLING
# ══════════════════════════════════════════════════════════════════════
@app.post("/billing/checkout")
async def checkout(product_id: str, user: dict = Depends(_get_user)):
    session_url = create_checkout_session(user["sub"], user["email"], product_id)
    return {"checkout_url": session_url}


@app.post("/billing/portal")
async def portal(user: dict = Depends(_get_user)):
    portal_url = create_portal_session(user["email"])
    return {"portal_url": portal_url}


@app.post("/billing/webhook")
async def billing_webhook(payload: dict, event_type: str = None):
    result = process_webhook(event_type or payload.get("type", ""), payload)
    return result


# ══════════════════════════════════════════════════════════════════════
# EVENTS
# ══════════════════════════════════════════════════════════════════════
@app.get("/events")
async def events(user: dict = Depends(_get_user), limit: int = 50):
    return {"events": get_event_history(user["sub"], limit=limit)}


@app.post("/events/subscribe")
async def subscribe(event_type: str, webhook_url: str, user: dict = Depends(_get_user)):
    subscribe_to_events(event_type, lambda e: _forward_webhook(webhook_url, e))
    return {"status": "subscribed", "event_type": event_type}


def _forward_webhook(url: str, event: dict):
    try:
        import httpx
        httpx.post(url, json=event, timeout=5)
    except Exception:
        pass


if __name__ == "__main__":
    import uvicorn
    port = int(os.environ.get("PORT", 8020))
    uvicorn.run(app, host="0.0.0.0", port=port)

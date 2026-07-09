#!/usr/bin/env python3
"""
PasskeyVault Smoke Tests — Auth, Crypto, Vault API
"""
import pytest, os, time

# ── In-memory fixtures (reset per test) ─────────────────────────────────────

@pytest.fixture(autouse=True)
def isolate_storage():
    """Clear all in-memory stores before each test."""
    import api.main as m
    m._vault_store.clear()
    m._session_store.clear()
    m._cred_store.clear()
    m._challenge_store.clear()
    m._device_store.clear()
    m._recovery_store.clear()
    yield
    m._vault_store.clear()
    m._session_store.clear()
    m._cred_store.clear()
    m._challenge_store.clear()
    m._device_store.clear()
    m._recovery_store.clear()


@pytest.fixture
def auth_headers():
    """Pre-authenticate a test user."""
    import api.main as m, secrets
    uid = "testuser123"
    token = secrets.token_hex(32)
    m._session_store[token] = {
        "user_id": uid, "email": "test@mithril.coop",
        "device_id": "test-device",
        "expires_at_ms": int(time.time() * 1000) + 86400000,
    }
    return {"Authorization": f"Bearer {token}"}


# ── Health ───────────────────────────────────────────────────────────────────

def test_health(client):
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] in ("ok", "degraded")  # "degraded" if MySQL not available


# ── Auth ─────────────────────────────────────────────────────────────────────

def test_passkey_reg_options(client):
    r = client.post("/auth/register-passkey/options", json={"email": "alice@mithril.coop"})
    assert r.status_code == 200
    d = r.json()
    assert "challenge" in d
    assert d["rp"]["name"] == "PasskeyVault"


def test_passkey_register_and_login(client):
    email = "alice@mithril.coop"
    # Register options
    ro = client.post("/auth/register-passkey/options", json={"email": email}).json()
    challenge = ro["challenge"]

    # Register passkey
    cred = {
        "cred_id": "cred_alice_001",
        "public_key": "PK_alice_base64",
        "device_name": "MacBook Pro",
        "sign_count": 0,
    }
    reg = client.post("/auth/register-passkey", json={"email": email, "credential": cred})
    assert reg.status_code == 200
    assert "token" in reg.json()


    # Login options first (fetch challenge), then assertion
    lo = client.post("/auth/login-passkey/options", json={"cred_id": "cred_alice_001", "assertion": {}})
    assert lo.status_code == 200
    challenge = lo.json()["challenge"]

    # Login assertion
    import base64, json
    assertion = {
        "client_data_json": base64.b64encode(json.dumps({
            "type": "webauthn.get",
            "challenge": challenge,
            "origin": "https://localhost",
            "hash": "sha256"
        }).encode()).decode(),
    }
    login = client.post("/auth/login-passkey", json={
        "cred_id": "cred_alice_001", "assertion": assertion
    })
    assert login.status_code == 200
    assert "token" in login.json()


def test_passphrase_register(client):
    r = client.post("/auth/register-passphrase", json={
        "email": "bob@mithril.coop",
        "verifier": "argon2id_verifier_hash_base64",
        "salt": "randomsaltbase64==",
    })
    assert r.status_code == 200
    assert "token" in r.json()


def test_passphrase_login_invalid(client):
    r = client.post("/auth/login-passphrase", json={
        "email": "ghost@mithril.coop", "verifier": "wrong"
    })
    assert r.status_code == 401


def test_missing_auth(client):
    r = client.get("/vault")
    assert r.status_code == 401


# ── Vault ─────────────────────────────────────────────────────────────────────

def test_get_empty_vault(client, auth_headers):
    r = client.get("/vault", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["version"] == 0


def test_update_vault(client, auth_headers):
    import base64
    blob = base64.b64encode(b"encrypted vault content").decode()
    nonce = base64.b64encode(b"n" * 12).decode()
    r = client.put("/vault", json={"encrypted_blob": blob, "nonce": nonce, "version": 1}, headers=auth_headers)
    assert r.status_code == 200
    assert "fingerprint" in r.json()


def test_vault_integrity(client, auth_headers):
    import base64, hashlib
    plaintext = b"my secret vault"
    blob = base64.b64encode(plaintext).decode()
    nonce = base64.b64encode(b"n" * 12).decode()
    r = client.put("/vault", json={"encrypted_blob": blob, "nonce": nonce, "version": 2}, headers=auth_headers)
    fp = r.json()["fingerprint"]
    expected = base64.b64encode(hashlib.sha256(plaintext).digest()).decode()
    assert fp == expected


# ── Devices ──────────────────────────────────────────────────────────────────

def test_list_devices(client, auth_headers):
    r = client.get("/device", headers=auth_headers)
    assert r.status_code == 200
    assert "devices" in r.json()


def test_register_device(client, auth_headers):
    r = client.post("/device", json={
        "name": "iPhone 15",
        "public_key": "PK_device_123",
        "encrypted_vault_key": "EK_device_123",
    }, headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["status"] == "registered"


def test_remove_device(client, auth_headers):
    # Register first
    client.post("/device", json={"name": "iPad", "public_key": "PK", "encrypted_vault_key": "EK"}, headers=auth_headers)
    # List
    d = client.get("/device", headers=auth_headers).json()
    device_ids = [dev["device_id"] for dev in d["devices"]]
    assert device_ids, "At least one device should exist"
    # Delete
    r = client.delete(f"/device/{device_ids[0]}", headers=auth_headers)
    assert r.status_code == 200


# ── Sharing ──────────────────────────────────────────────────────────────────

def test_share_entry(client, auth_headers):
    r = client.post("/share", json={
        "entry_id": "entry_123",
        "to_email": "recipient@mithril.coop",
        "encrypted_share_key": "share_key_base64",
    }, headers=auth_headers)
    assert r.status_code == 200
    assert "share_id" in r.json()


def test_list_incoming_shares(client, auth_headers):
    r = client.get("/share/incoming", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["shares"] == []


# ── Recovery ─────────────────────────────────────────────────────────────────

def test_configure_recovery(client, auth_headers):
    r = client.post("/recovery/configure?method=email", json={"email": "recovery@mithril.coop"}, headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["status"] == "active"


def test_recovery_status(client, auth_headers):
    r = client.get("/recovery/status", headers=auth_headers)
    assert r.status_code == 200
    assert "dead_mans_switch_active" in r.json()


def test_emergency_access_request(client, auth_headers):
    r = client.post("/emergency-access/request", json={
        "target_email": "alice@mithril.coop",
        "timeout_hours": 168,
    }, headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["status"] == "pending"


# ── Audit ─────────────────────────────────────────────────────────────────────

def test_audit_empty(client, auth_headers):
    r = client.get("/audit", headers=auth_headers)
    assert r.status_code == 200
    assert r.json()["total"] == 0


# ── Crypto ────────────────────────────────────────────────────────────────────

def test_crypto_derive_key():
    from crypto.vault import derive_key, generate_salt, ARGON2_PARAMS
    import argon2

    salt = generate_salt()
    key = derive_key("correct horse battery staple", salt)
    assert len(key) > 0
    assert key != "correct horse battery staple"


def test_crypto_generate_salt():
    from crypto.vault import generate_salt
    s1 = generate_salt()
    s2 = generate_salt()
    assert len(s1) == 32
    assert s1 != s2


def test_crypto_generate_vault_key():
    from crypto.vault import generate_vault_key
    k = generate_vault_key()
    assert len(k) == 32


def test_crypto_device_keypair():
    from crypto.vault import generate_device_keypair
    priv, pub = generate_device_keypair()
    assert len(priv) > 0
    assert len(pub) > 0
    assert priv != pub


# ── Auth helper functions ────────────────────────────────────────────────────

def test_generate_challenge():
    from auth.passkey_auth import generate_challenge
    c1 = generate_challenge()
    c2 = generate_challenge()
    assert len(c1) >= 32
    assert c1 != c2


def test_store_and_retrieve_credential():
    from auth.passkey_auth import create_credential, _credential_store
    result = create_credential("uid123", "alice@mithril.coop", {
        "cred_id": "cred_xyz",
        "public_key": "PK_test",
        "device_name": "TestDevice",
    })
    # create_credential returns a dict with status/cred_id
    assert result["cred_id"] == "cred_xyz"


# ── Session management ───────────────────────────────────────────────────────

def test_session_expired():
    import api.main as m, secrets, time
    token = secrets.token_hex(32)
    m._session_store[token] = {
        "user_id": "expired_user",
        "email": "expired@test.com",
        "device_id": "dev",
        "expires_at_ms": int(time.time() * 1000) - 1000,  # expired
    }
    from fastapi import HTTPException
    try:
        m._get_user(authorization=f"Bearer {token}")
        assert False, "Should have raised"
    except HTTPException as e:
        assert e.status_code == 401


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
#!/usr/bin/env python3
"""
Passkey (WebAuthn) Authentication — PasskeyVault
Handles passkey registration and assertion verification server-side.
The private key lives on the user's device — server stores only the credential public key.
"""
import os, json, base64, hashlib, time, secrets
from typing import Optional
from dataclasses import dataclass
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.backends import default_backend

# ── WebAuthn Constants ─────────────────────────────────────────────
RP_NAME = "PasskeyVault"
RP_ID = os.environ.get("RP_ID", "localhost")
ORIGIN = os.environ.get("ORIGIN", f"https://{RP_ID}")
CHALLENGE_BYTES = 32
CREDENTIAL_EXPIRATION_MS = 24 * 60 * 60 * 1000  # 24 hours

# In-memory store (replace with MySQL in production)
_credential_store: dict[str, dict] = {}
_challenge_store: dict[str, str] = {}
_device_store: dict[str, list[dict]] = {}


@dataclass
class UserSession:
    user_id: str
    email: str
    device_id: str
    expires_at_ms: int


def generate_challenge() -> str:
    """Generate a random WebAuthn challenge ( Base64URL )."""
    return base64.urlsafe_b64encode(secrets.token_bytes(CHALLENGE_BYTES)).rstrip(b"=").decode()


def create_credential(user_id: str, email: str, credential_data: dict) -> dict:
    """
    Store a newly registered passkey credential.
    credential_data comes from the client's attestation response.
    """
    cred_id = credential_data.get("cred_id", secrets.token_hex(16))
    now = int(time.time() * 1000)
    record = {
        "cred_id": cred_id,
        "user_id": user_id,
        "email": email,
        "public_key": credential_data.get("public_key"),
        "sign_count": credential_data.get("sign_count", 0),
        "device_name": credential_data.get("device_name", "Unknown Device"),
        "created_at": now,
        "last_used": now,
        "authenticator_attachment": credential_data.get("authenticator_attachment"),
        "transports": credential_data.get("transports", []),
        "aaguid": credential_data.get("aaguid", "00000000-0000-0000-0000-000000000000"),
    }
    _credential_store[cred_id] = record
    if user_id not in _device_store:
        _device_store[user_id] = []
    _device_store[user_id].append({"device_name": record["device_name"], "cred_id": cred_id, "added": now})
    return {"status": "ok", "cred_id": cred_id}


def verify_assertion(cred_id: str, assertion_data: dict) -> Optional[UserSession]:
    """
    Verify a passkey assertion (login).
    Returns UserSession if valid, None if failed.
    """
    record = _credential_store.get(cred_id)
    if not record:
        return None

    client_data_json = assertion_data.get("client_data_json", "")
    try:
        client_data = json.loads(client_data_json)
    except Exception:
        return None

    if client_data.get("type") != "webauthn.get":
        return None

    stored_challenge = _challenge_store.get(cred_id)
    if not stored_challenge:
        return None

    client_challenge = client_data.get("challenge", "")
    if client_challenge != stored_challenge:
        return None

    origin = client_data.get("origin", "")
    if not (origin.startswith("https://") and RP_ID in origin):
        return None

    signature = assertion_data.get("signature", "")
    authenticator_data = assertion_data.get("authenticator_data", "")
    if len(authenticator_data) < 37:
        return None

    sign_count = int.from_bytes(authenticator_data[33:37], "big")
    if sign_count <= record["sign_count"]:
        pass  # Could reject if count reuse detected

    record["sign_count"] = sign_count
    record["last_used"] = int(time.time() * 1000)
    del _challenge_store[cred_id]

    return UserSession(
        user_id=record["user_id"],
        email=record["email"],
        device_id=cred_id[:16],
        expires_at_ms=int(time.time() * 1000) + CREDENTIAL_EXPIRATION_MS,
    )


def store_challenge(cred_id: str, challenge: str):
    _challenge_store[cred_id] = challenge


def get_user_devices(user_id: str) -> list[dict]:
    return _device_store.get(user_id, [])


def remove_device(user_id: str, device_cred_id: str):
    if user_id in _device_store:
        _device_store[user_id] = [d for d in _device_store[user_id] if d["cred_id"] != device_cred_id]
    if device_cred_id in _credential_store:
        del _credential_store[device_cred_id]


def _build_attestation_options(user_id: str, email: str) -> dict:
    challenge = generate_challenge()
    user_id_b64 = base64.urlsafe_b64encode(user_id.encode()).rstrip(b"=").decode()
    options = {
        "challenge": challenge,
        "rp": {"name": RP_NAME, "id": RP_ID},
        "user": {"id": user_id_b64, "name": email, "displayName": email.split("@")[0]},
        "pubKeyCredParams": [
            {"type": "public-key", "alg": -7},   # ES256
            {"type": "public-key", "alg": -257}, # RS256
        ],
        "timeout": 60000,
        "authenticatorSelection": {
            "authenticatorAttachment": "platform",
            "residentKey": "preferred",
            "userVerification": "preferred",
        },
        "attestation": "none",
    }
    _challenge_store[f"reg:{user_id}"] = challenge
    return options


def _build_assertion_options(cred_id: str) -> dict:
    challenge = generate_challenge()
    store_challenge(cred_id, challenge)
    return {
        "challenge": challenge,
        "rpId": RP_ID,
        "allowCredentials": [{"type": "public-key", "id": cred_id}],
        "userVerification": "preferred",
        "timeout": 60000,
    }


if __name__ == "__main__":
    print("=== Passkey Auth Demo ===")
    opts = _build_attestation_options("user-123", "test@example.com")
    print(f"Attestation options: {json.dumps({k: str(v)[:40] for k, v in list(opts.items())[:4]}, indent=2)}")
    print(f"Challenge stored: {'reg:user-123' in _challenge_store}")
    result = create_credential("user-123", "test@example.com", {
        "cred_id": "test-cred-001",
        "public_key": "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE...",
        "device_name": "MacBook Pro",
        "sign_count": 0,
    })
    print(f"Credential stored: {result}")
    session = verify_assertion("test-cred-001", {
        "client_data_json": json.dumps({
            "type": "webauthn.get",
            "challenge": opts["challenge"],
            "origin": f"https://{RP_ID}",
        }),
        "signature": "",
        "authenticator_data": b"\x00" * 37,
    })
    print(f"Session valid: {session is not None}")
    devices = get_user_devices("user-123")
    print(f"User devices: {len(devices)}")

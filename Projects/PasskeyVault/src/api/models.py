from pydantic import BaseModel
from typing import Optional


class RegisterPasskeyRequest(BaseModel):
    email: str
    credential: dict  # Attestation response from client


class LoginPasskeyRequest(BaseModel):
    cred_id: str
    assertion: dict  # Assertion response from client


class RegisterPassphraseRequest(BaseModel):
    email: str
    verifier: str      # Argon2id-derived verifier hash stored server-side
    salt: str         # Base64 salt used for derivation


class LoginPassphraseRequest(BaseModel):
    email: str
    verifier: str


class UpdateVaultRequest(BaseModel):
    encrypted_blob: str   # Base64 AES-256-GCM encrypted vault
    nonce: str            # Base64 nonce
    version: int


class RegisterDeviceRequest(BaseModel):
    name: str
    public_key: str         # Ed25519 public key, base64
    encrypted_vault_key: str


class ShareEntryRequest(BaseModel):
    entry_id: str
    to_email: str
    encrypted_share_key: str  # Vault key encrypted with recipient's public key


class EmergencyAccessRequest(BaseModel):
    target_email: str
    timeout_hours: int = 168  # 7 days default

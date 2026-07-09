#!/usr/bin/env python3
"""
Vault Crypto — PasskeyVault
Zero-knowledge vault encryption. Server never sees plaintext.
All crypto is client-side; this module is for server-side key validation only.
"""
import secrets, hashlib, base64, argon2
from nacl.public import PrivateKey, PublicKey, SealedBox
from nacl.secret import SecretBox
from nacl.exceptions import CryptoError
from cryptography.hazmat.primitives.ciphers.aead import AESCCM
import hmac

# ── Constants ───────────────────────────────────────────────
SALT_LEN = 32          # 256-bit random salt
VAULT_KEY_LEN = 32     # 256-bit vault key
DEVICE_KEY_LEN = 32    # 256-bit device key
ARGON2_PARAMS = {
    "memory_cost": 65536,   # 64 MB
    "time_cost": 3,
    "parallelism": 4,
    "hash_len": 32,
    "salt_len": SALT_LEN,
    "type": argon2.low_level.Type.ID,  # Argon2id
}
CHUNK_SIZE = 64 * 1024  # 64 KB chunks for large vault blob streaming


def derive_key(passphrase: str, salt: bytes) -> bytes:
    """Derive encryption key from passphrase using Argon2id."""
    ph = argon2.PasswordHasher(**ARGON2_PARAMS)
    return ph.hash(passphrase.encode() + salt)


def generate_salt() -> bytes:
    return secrets.token_bytes(SALT_LEN)


def generate_vault_key() -> bytes:
    return secrets.token_bytes(VAULT_KEY_LEN)


def generate_device_keypair() -> tuple[bytes, bytes]:
    """Returns (private_key, public_key) as base64 strings."""
    sk = PrivateKey.generate()
    return base64.b64encode(sk_seed(sk)), base64.b64encode(bytes(sk.public_key))


def sk_seed(sk: PrivateKey) -> bytes:
    """Extract raw 32-byte seed from nacl PrivateKey."""
    return bytes(sk)[:32]


def encrypt_vault(vault_key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    """Encrypt vault blob with vault key. Returns (nonce, ciphertext)."""
    nonce = secrets.token_bytes(12)
    aesccm = AESCCM(vault_key, tag_size=16)
    ct = aesccm.encrypt(nonce, plaintext, None)
    return nonce, ct


def decrypt_vault(vault_key: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    """Decrypt vault blob. Raises CryptoError on failure."""
    aesccm = AESCCM(vault_key, tag_size=16)
    return aesccm.decrypt(nonce, ciphertext, None)


def wrap_vault_key_for_device(vault_key: bytes, device_public_key_b64: str) -> bytes:
    """Encrypt vault key for a specific device using SealedBox (ECDH + ChaCha20-Poly1305)."""
    device_pk = base64.b64decode(device_public_key_b64)
    pk = PublicKey(device_pk)
    sealed = SealedBox(pk).encrypt(vault_key)
    return base64.b64encode(sealed)


def unwrap_vault_key(device_private_key: bytes, wrapped_b64: str) -> bytes:
    """Decrypt vault key using device's private key."""
    wrapped = base64.b64decode(wrapped_b64)
    sk = PrivateKey(device_private_key[:32])
    unsealed = SealedBox(sk).decrypt(wrapped)
    return unsealed


def encrypt_entry(password: bytes, associated_data: bytes) -> tuple[bytes, bytes]:
    """Encrypt an individual entry field (extra defense-in-depth)."""
    nonce = secrets.token_bytes(12)
    aesccm = AESCCM(password, tag_size=16)
    return nonce, aesccm.encrypt(nonce, associated_data, None)


def compute_vault_fingerprint(vault_blob: bytes) -> str:
    """SHA-256 fingerprint of vault blob for integrity verification."""
    return base64.b64encode(hashlib.sha256(vault_blob).digest()).decode()


def verify_vault_signature(signature_b64: str, message: bytes, public_key_b64: str) -> bool:
    """Verify a vault integrity signature using Ed25519."""
    try:
        from nacl.signing import VerifyKey
        vk = VerifyKey(base64.b64decode(public_key_b64))
        vk.verify(message, base64.b64decode(signature_b64))
        return True
    except CryptoError:
        return False


def hmac_sha256(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, hashlib.sha256).digest()


def hash_passphrase(passphrase: str, salt: bytes) -> str:
    """Server-side verification hash of passphrase."""
    key = derive_key(passphrase, salt)
    return base64.b64encode(hashlib.sha256(key).digest()).decode()


def challenge_response(challenge_b64: str, private_key_seed: bytes) -> str:
    """Sign a server challenge using device private key for authentication."""
    from nacl.signing import SigningKey
    sk = SigningKey(private_key_seed)
    signed = sk.sign(base64.b64decode(challenge_b64))
    return base64.b64encode(signed.signature).decode()


if __name__ == "__main__":
    # Demo
    print("=== PasskeyVault Crypto Demo ===")
    salt = generate_salt()
    print(f"Salt (base64): {base64.b64encode(salt).decode()[:40]}...")

    vault_key = generate_vault_key()
    print(f"Vault key (base64): {base64.b64encode(vault_key).decode()[:40]}...")

    device_sk_b64, device_pk_b64 = generate_device_keypair()
    print(f"Device PK (base64): {device_pk_b64[:40]}...")

    wrapped = wrap_vault_key_for_device(vault_key, device_pk_b64)
    print(f"Wrapped vault key: {wrapped[:40]}...")

    plaintext = b"Hello, this is my secret password: SuperSecret123!"
    nonce, ct = encrypt_vault(vault_key, plaintext)
    pt = decrypt_vault(vault_key, nonce, ct)
    print(f"Encrypt/decrypt: {pt == plaintext}")

    fp = compute_vault_fingerprint(ct)
    print(f"Vault fingerprint: {fp[:40]}...")

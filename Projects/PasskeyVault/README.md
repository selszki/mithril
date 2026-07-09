# PasskeyVault

> **Privacy-first, self-hosted password manager with passkey (WebAuthn) primary auth.**
> Zero-knowledge architecture — the server never sees your plaintext passwords or master secret.

## What It Is

PasskeyVault is a self-hosted password manager where the vault server is only ever used for **encrypted blob storage and sync**. All cryptographic operations happen client-side. Even a fully compromised server cannot reveal your passwords.

**Primary auth: passkeys (WebAuthn)** — hardware-bound, phishing-resistant, no shared secrets.

## Key Architecture

```
You (device)
├── Master Key (derived from passphrase via Argon2id)
├── Vault Key (random 256-bit, encrypted with Master Key)
└── Device Key (Ed25519, registered with server)

Server
├── User account (email, salt, passkey credential ID)
└── Encrypted vault blob (server CANNOT decrypt — no key material)
```

## Features

### Core (v1)
- ✅ Passkey registration + login (WebAuthn)
- ✅ Fallback passphrase login (Argon2id)
- ✅ Vault entries: username, password, TOTP, secure notes, URLs, tags
- ✅ Password generator (configurable: length, chars, word-based)
- ✅ Folders organization
- ✅ End-to-end encrypted vault sync across devices
- ✅ Dead man's switch (missed check-in triggers recovery)
- ✅ Emergency access (designated recipients request vault access after timeout)

### Security (v1)
- ✅ Argon2id for key derivation (memory-hard, GPU/ASIC resistant)
- ✅ AES-256-GCM for vault encryption
- ✅ ChaCha20-Poly1305 via SealedBox for device key exchange
- ✅ Constant-time comparison for all secrets
- ✅ No JS crypto in browser — native messaging to desktop app
- ✅ Per-device vault key wrapping (device can decrypt vault, server cannot)

### Client Platforms
- **Tauri desktop** (macOS, Windows, Linux) — Rust backend, native crypto
- **Browser extension** (Chrome/Firefox) — manifest v3, native messaging
- **CLI** — self-host server management

## Quick Start

```bash
# Server
cd src && pip install fastapi uvicorn argon2-cffi pynacl pycryptodome mysql-connector-python
python3 -m uvicorn api.main:app --port 8010

# CLI
python3 src/client/vault_cli.py register you@example.com
python3 src/client/vault_cli.py login you@example.com yourpassphrase
python3 src/client/vault_cli.py vault
python3 src/client/vault_cli.py add --title "GitHub" --username "you@example.com" --password "secret123"
python3 src/client/vault_cli.py generate -l 32
python3 src/client/vault_cli.py devices
```

## MITHRIL Design Checklist

1. ✅ **Individual sovereignty** — self-hosted, server sees nothing
2. ✅ **AI augments human judgment** — N/A for password manager
3. ✅ **Defense in depth** — Argon2id + AES-256-GCM + per-device wrapping
4. ✅ **Open source** — AGPL core
5. ✅ **Failure mode** — passphrase forgotten = vault unrecoverable (by design)

## Revenue

| Tier | Price | Features |
|------|-------|----------|
| Free | $0 | 50 entries, 2 devices, self-hosted only |
| Plus | $5/mo | Unlimited entries, unlimited devices, breach monitoring, TOTP, secure sharing |
| Lifetime | $129 one-time | All Plus, forever |
| Family | $9/mo | Up to 5 family members, shared family vault |

## Security Properties

- **Zero knowledge**: Server stores only encrypted blobs. No master key, no vault key, no decryption capability.
- **Passkey phishing resistance**: WebAuthn credentials are scoped to the RP ID — cannot be used on lookalike domains.
- **Memory hardening**: Argon2id requires significant memory (64MB) and time — makes GPU/ASIC attacks impractical.
- **No JS crypto in browser**: All crypto operations happen in the native Tauri app, communicated via secure IPC.
- **Passphrase unrecoverability**: If passphrase is forgotten, vault is permanently unrecoverable — by design.

## Related Products

- **GhostOut** — Privacy erasure tool (data broker removal)
- **CodeHunter** — Bug bounty intelligence (RAG-powered vulnerability DB)
- **RedFlag** — Surface monitoring + breach aggregation
- **Warden** — Real-time device posture monitoring
- **CipherGate** — End-to-end encrypted file sharing
- **StealthRoute** — Privacy-preserving network routing
- **Sentinel** — Enterprise threat detection + dark web monitoring

---
*Mithril Security Cooperative — Security. Privacy. Sovereignty.*

# PasskeyVault — Product Specification

> Privacy-first, self-hosted password manager with passkey (WebAuthn) primary auth. Zero knowledge architecture — server never sees plaintext passwords or master secret.

## 1. Concept

PasskeyVault is a self-hosted password manager where the vault server is only ever used for encrypted blob storage and sync. The client-side handles all crypto. Even a compromised server cannot reveal passwords because it never has access to the master key or any decryption key material.

## 2. Architecture

### Core Principle: Zero-Knowledge
- Client encrypts vault with master key (derived from passphrase via Argon2id)
- Server stores only encrypted blobs — it cannot decrypt anything
- Sync across devices uses public-key encryption (vault key encrypted per device key)
- Passkeys (WebAuthn) replace the master password — hardware-bound, phishing-resistant

### Key Storage
```
User's device
├── Master Key (derived from passphrase via Argon2id)
├── Vault Key (random 256-bit, encrypted with Master Key)
└── Device Key (Ed25519, public key registered with server)

Server
├── User account (email, salt, passkey registration)
├── Encrypted vault blob (encrypted with Vault Key)
└── Per-device encrypted vault key (encrypted with Device Public Key)
```

### Recovery Mechanism
- Dead man's switch: configurable check-in interval (weekly/monthly)
- If missed → emergency recovery key (user's designated recipient's public key) can trigger partial vault recovery
- Smart contract on Ethereum L2 for self-executing inheritance (optional CipherGate integration)

## 3. Features

### Core (v1)
- [ ] Passkey registration + login (WebAuthn)
- [ ] Fallback passphrase (Argon2id)
- [ ] Vault: entries with username, password, TOTP, secure notes, URLs
- [ ] Password generator (configurable: length, chars, words)
- [ ] Folders/tags organization
- [ ] Vault search (client-side, encrypted search)
- [ ] Auto-fill WebExtension (Chrome/Firefox)
- [ ] End-to-end encrypted sync across devices
- [ ] Import from 1Password, Bitwarden, LastPass (encrypted export)

### Security (v1)
- [ ] Argon2id for key derivation (memory-hard, GPU/ASIC resistant)
- [ ] AES-256-GCM for vault encryption
- [ ] ChaCha20-Poly1305 for device key encryption
- [ ] Constant-time comparison for all secrets
- [ ] CSP + HSTS headers
- [ ] No JS crypto in WebExtension (native messaging to desktop app)

### Advanced (v2)
- [ ] Breach monitoring (check password hashes against HIBP API — client-side k-anonymity)
- [ ] TOTP generator built in
- [ ] Secure password sharing (share entry with another PasskeyVault user, server never sees share key)
- [ ] YubiKey enrollment
- [ ] Emergency access (designated recipients can request vault access after timeout)

### Platform Targets
- macOS (Swift, native)
- Windows (Tauri + Rust)
- Linux (Tauri + Rust)
- CLI (self-host server management)
- Browser extension (auto-fill)

## 4. Data Model

```
User
  id: uuid
  email: string
  salt: base64 (for Argon2id fallback)
  passkey_credential_id: string
  passkey_public_key: base64
  passkey_sign_count: int
  created_at: timestamp
  last_check_in: timestamp
  tier: enum[free, premium, lifetime]

Vault
  id: uuid
  user_id: uuid
  encrypted_blob: base64 (AES-256-GCM)
  nonce: base64
  version: int (for migrations)
  updated_at: timestamp

Device
  id: uuid
  user_id: uuid
  name: string (e.g. "MacBook Pro")
  public_key: base64 (Ed25519)
  encrypted_vault_key: base64
  created_at: timestamp
  last_seen: timestamp

Entry
  id: uuid
  folder: string
  title: string (encrypted)
  username: string (encrypted)
  password: string (encrypted)
  totp_secret: string (encrypted)
  url_pattern: string (encrypted)
  notes: string (encrypted)
  tags: list[string] (encrypted)
  created_at: timestamp
  updated_at: timestamp

Share
  id: uuid
  entry_id: uuid
  to_user_id: uuid
  encrypted_share_key: base64 (encrypted with recipient's public key)
  created_at: timestamp
```

## 5. API

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `POST /auth/register-passkey` | POST | — | Register passkey credential |
| `POST /auth/login-passkey` | POST | — | Authenticate with passkey assertion |
| `POST /auth/register-passphrase` | POST | — | Fallback passphrase registration |
| `POST /auth/login-passphrase` | POST | — | Authenticate with passphrase |
| `GET /vault` | GET | Bearer | Get encrypted vault blob |
| `PUT /vault` | PUT | Bearer | Update encrypted vault blob |
| `GET /device/:id/vault-key` | GET | Bearer | Get per-device encrypted vault key |
| `POST /device` | POST | Bearer | Register new device |
| `DELETE /device/:id` | POST | Bearer | Remove device |
| `POST /share` | POST | Bearer | Share entry with another user |
| `GET /share/incoming` | GET | Bearer | List incoming shares |
| `POST /emergency-access` | POST | Bearer | Request emergency access to another user's vault |
| `GET /health` | GET | — | Health check |

## 6. Tech Stack

- **Backend:** FastAPI (Python 3.11+), Docker on Hetzner via Coolify
- **Database:** MySQL (DigitalOcean) — stores only encrypted blobs + user metadata
- **Crypto:** PyNaCl (/libsodium) for Ed25519, Argon2id via argon2-cffi, PyCryptodome for AES-256-GCM
- **Passkey:** `WebAuthn` Python library (python3-fido2)
- **Clients:** Tauri 2.0 (Rust + React) for desktop; Swift for macOS; WebExtension (manifest v3)
- **Sync:** Conflict-free replicated data type (CRDT) for offline-first sync

## 7. Revenue

| Tier | Price | Features |
|------|-------|----------|
| Free | $0 | 50 entries, 2 devices, self-hosted only |
| Plus | $5/mo | Unlimited entries, unlimited devices, breach monitoring, TOTP, secure sharing |
| Lifetime | $129 one-time | All Plus features, forever |
| Family | $9/mo | Up to 5 family members, shared family vault |

## 8. Security Considerations

- Passphrase fallback is weakest link — enforce high-entropy passphrases (zxcvbn or similar strength meter)
- No master password recovery — if forgotten, vault is unrecoverable (by design)
- WebExtension communicates via native messaging only — no JS crypto in browser context
- Server-side rate limiting: 5 passkey assertion attempts per minute, 3 passphrase attempts per 5 minutes
- All secrets cleared from memory immediately after use (memzero pattern)
- Encrypted vault blob is stored with a version field — allows client-side key rotation without server involvement
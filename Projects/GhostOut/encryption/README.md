# Privacy Guardian - Encryption Module

## Overview

This module implements **AES-256-GCM envelope encryption** to protect sensitive PII (Personally Identifiable Information) in the Privacy Guardian system.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        CLIENT (Browser)                          │
│  ┌─────────────────────────────────────────────────────────────┐ │
│  │  Master Password ──► PBKDF2 ──► KEK                       │ │
│  │                        KEK ──► Encrypt/Decrypt DEK          │ │
│  │                        DEK ──► Encrypt/Decrypt PII           │ │
│  └─────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────┘
                              │
                              │ Encrypted DEK (safe to transmit)
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│                         SERVER (Database)                        │
│  ┌─────────────────────────────────────────────────────────────┐ │
│  │  Stores:                                                    │ │
│  │  • Encrypted DEK (cannot be decrypted without KEK)          │ │
│  │  • Encrypted PII fields                                     │ │
│  │  • Searchable hashes (for lookups without decrypting)       │ │
│  │  • Master Key (in HSM/ENV - server-side only)              │ │
│  └─────────────────────────────────────────────────────────────┘ │
└─────────────────────────────────────────────────────────────────┘
```

## Key Concepts

### Envelope Encryption

1. **Master Key (MK)**: Stored in environment variable, never in code
2. **Key Encryption Key (KEK)**: Derived from user password (client-side)
3. **Data Encryption Key (DEK)**: Randomly generated, encrypted with KEK

### Zero-Knowledge Design

- **Password NEVER leaves the client**
- **Server NEVER sees plaintext PII**
- **DEK is encrypted before transmission**

## Files

| File | Description |
|------|-------------|
| `src/crypto-service.ts` | Core AES-256-GCM encryption/decryption |
| `src/key-manager.ts` | DEK lifecycle management |
| `src/zero-knowledge.ts` | Client-side encryption |
| `scripts/migrate-existing-data.ts` | One-time migration script |

## Setup

### 1. Generate Master Key

```bash
openssl rand -hex 32
```

Add to `.env`:
```
ENCRYPTION_MASTER_KEY=your_generated_key_here
```

### 2. Run Migration

```bash
cd encryption
bun install
bun run migrate
```

This will:
- Create encryption_keys table
- Create key_rotation_history table  
- Encrypt all existing PII

## Usage

### Server-Side Encryption (Node.js)

```typescript
import { cryptoService } from './src/crypto-service';
import KeyManager from './src/key-manager';

// Initialize with master key
const crypto = new CryptoService(process.env.ENCRYPTION_MASTER_KEY);

// Create DEK for user
const keyManager = new KeyManager(dbPool);
const dekInfo = await keyManager.createDEK(userId);

// Encrypt data
const encrypted = crypto.encrypt(plaintext, dekInfo.dek);

// Decrypt data
const decrypted = crypto.decrypt(encrypted, dekInfo.dek);
```

### Client-Side (Zero-Knowledge)

```typescript
import { ZeroKnowledgeClient } from './src/zero-knowledge';

// Registration
const client = new ZeroKnowledgeClient();
client.deriveKEKFromPassword(password);
client.generateDEK();
const encryptedDEK = client.encryptDEK();

// Send to server:
// - encryptedDEK
// - client.getSalt()
// - passwordVerifier

// Encrypt field
const encryptedSSN = client.encryptField('123-45-6789');

// Decrypt field
const ssn = client.decryptField(encryptedSSN);

// Logout - clear keys
client.clearKeys();
```

## Key Rotation

Keys should be rotated periodically:

```bash
# Via KeyManager API
await keyManager.rotateDEK(userId);
```

This:
1. Creates new DEK
2. Re-encrypts all user data
3. Records rotation history
4. Deactivates old DEK

## Search Without Decryption

For searching encrypted fields, use hashed values:

```typescript
// When storing
const hash = crypto.hashForSearch(ssn);
await db.query('INSERT INTO user_profiles (ssn_hash) VALUES (?)', [hash]);

// When searching
const searchHash = crypto.hashForSearch('123-45-6789');
await db.query('SELECT * FROM user_profiles WHERE ssn_hash = ?', [searchHash]);
```

## Security Considerations

1. **Master Key**: Store in HSM in production, not in code or version control
2. **Password Requirements**: Enforce strong passwords (12+ chars, mixed case, numbers, symbols)
3. **Key Rotation**: Rotate DEKs every 90 days
4. **Key Backup**: Backup master key securely (split knowledge, Shamir's Secret Sharing)
5. **Memory Security**: Clear keys from memory after use
6. **Audit Logging**: Monitor key access patterns

## Compliance

| Regulation | Requirement | Implementation |
|------------|-------------|----------------|
| GDPR | Encryption of PII | AES-256-GCM |
| CCPA | Reasonable security | Envelope encryption |
| HIPAA | Encryption at rest | DEK rotation |
| SOC 2 | Key management | Key rotation history |

## Migration Status

Run the migration script to encrypt existing data:

```bash
cd privacy-guardian/encryption
bun install
bun run migrate
```

The migration will:
- ✅ Create encryption tables
- ✅ Generate DEK for each user
- ✅ Encrypt all PII fields
- ✅ Create searchable hashes
- ✅ Verify encryption integrity

## Troubleshooting

**"Master key not configured"**
- Ensure `ENCRYPTION_MASTER_KEY` is set in `.env`
- Key must be 32 bytes (64 hex characters)

**"Decryption failed"**
- Key may have been rotated
- Verify correct DEK is being used
- Check encryption version matches

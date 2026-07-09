# CipherGate — MPC Crypto Inheritance

> Cryptographic self-executing inheritance for crypto wallets. The service NEVER holds keys. If you miss check-ins, funds auto-transfer to your recipients via smart contract. No lawyers. No court. Just math.

## MITHRIL Design Checklist

| Question | Answer |
|----------|--------|
| Increase individual sovereignty? | Yes — users control their own key shards; service is a facilitator not a custodian |
| AI augment rather than replace? | Yes — MPC ceremony coordination, not AI decision-making |
| Multiple layers of defense? | Yes — 2-of-3 key shards + ZK check-in + grace period + inheritance delay |
| Could be open source? | Yes — Solidity contract and MPC protocol can be fully open |
| Failure mode? | User loses all 3 shards → funds unrecoverable (by design — no backdoor) |

---

## Core Principle

**The service NEVER holds full key material — not even encrypted.**

- 2-of-3 threshold signatures: user holds 1 shard, Mithril holds 1 shard, hardware wallet holds 1 shard
- Any 2 of 3 can sign/recover — but no single party ever has the full key
- Zero-knowledge check-ins: server only sees a hash, never plaintext content

## Architecture

```
User Device (shard 1) ─────┐
                           ├──► MPC Ceremony ──► Public Key (on-chain)
Mithril Server (shard 2) ──┤       │
                           │       ▼
Hardware Wallet (shard 3) ─┘   Threshold signing
                                   │
                                   ▼
                         Smart Contract (Arbitrum/Base)
                         Dead man's switch + auto-release
```

## How It Works

1. **Setup** — User creates a wallet, MPC ceremony generates threshold key (no single party sees full key)
2. **Check-In** — Client encrypts a payload, hashes it, sends only the hash to server every N days
3. **Missed Check-In** — After grace period, smart contract triggers the release process
4. **Inheritance Delay** — Configurable delay (default 30 days) lets emergency contacts dispute if needed
5. **Release** — Funds auto-distribute to recipients per the will contract

## Check-In Flow (Zero-Knowledge)

```
Client                             Server                          Contract
  │                                  │                                │
  ▼                                  ▼                                ▼
encrypt(timestamp, wallet_id)  ──── hash()  ──────────────► verify(hash, deadline)
                                                                    │
                                                                    ▼
                                                           reset deadline OR trigger
```

Server never sees plaintext check-in content — only the hash and deadline.

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Service health |
| POST | `/wallets` | Create new MPC wallet |
| GET | `/wallets/{id}` | Get wallet + ceremony status |
| POST | `/wallets/{id}/recipients` | Add inheritance recipient |
| POST | `/wallets/{id}/ceremony/user-share` | Submit user shard |
| POST | `/wallets/{id}/ceremony/mithril-share` | Submit Mithril shard |
| POST | `/wallets/{id}/ceremony/complete` | Complete MPC ceremony |
| POST | `/wallets/{id}/checkin` | Submit ZK check-in proof |
| GET | `/wallets/{id}/checkin/status` | Check-in status |
| POST | `/wallets/{id}/recovery/start` | Start key recovery |
| GET | `/wallets/{id}/contract` | Get contract deployment info |
| GET | `/wallets/{id}/events` | Inheritance event log |

## Smart Contract

The `CipherGateInheritance` Solidity contract lives on Arbitrum/Base L2:
- Check-in resets the deadline
- Grace period after missed check-in
- Inheritance delay before funds release
- Emergency pause (any 2-of-3 shard holders)
- Self-executing — anyone can call `release()` after delay

## Running Tests

```bash
pip install -e .
pytest tests/ -v
```

## Dependencies

```
fastapi, uvicorn, pydantic, web3
```

## Security Notes

- Key shards never leave user hardware in plaintext
- Server-side share is generated in HSM, never logged
- ZK check-in: server stores only hash, cannot reconstruct plaintext
- No backdoor — if user loses all 3 shards, funds are unrecoverable by design
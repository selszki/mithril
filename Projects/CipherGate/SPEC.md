# CipherGate — MPC Dead Man's Switch + Crypto Inheritance

> Cryptographic self-executing inheritance for crypto wallets. Uses MPC (multi-party computation) so the service NEVER holds keys. Configurable proof-of-life check-ins. If you miss check-ins, funds auto-transfer to designated recipients via smart contract. No lawyers. No court. Just math.

## Concept
Your crypto is yours — until you can't access it. Then it goes where you intended. CipherGate uses MPC to create a threshold key setup: you hold one shard, Mithril holds one shard, a third shard is on your YubiKey/hardware wallet. Any two shards can recover. If you miss periodic encrypted check-ins, the smart contract releases funds to your designated recipients. The service NEVER has full key material — not even in encrypted form.

## Architecture
- MPC: 2-of-3 threshold signature scheme (GG20 or FROST)
- Key shards: user device + Mithril server + hardware wallet
- Proof-of-life: encrypted timestamped ping (client-side encrypted, server verifies aliveness without seeing content)
- Smart contract: Solidity on Ethereum L2 (Arbitrum/Base) for self-executing will
- Recovery: any 2-of-3 shards reconstructs full key
- Dead man's switch: 30/60/90 day configurable timeout

## Features
- [ ] 2-of-3 MPC key setup (GG20)
- [ ] Hardware wallet enrollment (Ledger/Trezor)
- [ ] Proof-of-life check-in (encrypted, zero-knowledge to server)
- [ ] Designated recipient list (multiple addresses)
- [ ] Ethereum L2 smart contract (self-executing will)
- [ ] Emergency recovery (2-of-3 key holders)
- [ ] Inheritance delay (configurable: immediate / 30 / 90 days)
- [ ] Activity alerts (weekly auto-check-in notification)
- [ ] Mobile app (read-only balance + check-in)
- [ ] YubiKey enrollment (WebAuthn)

## Revenue
- Free: 1 wallet, 30-day check-in
- Premium $10/mo: unlimited wallets, 7-day check-in, multiple recipients
- Lifetime $199: all features forever

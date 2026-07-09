# 🛡️ Mithril — Security. Privacy. Sovereignty.

**Mithril is a worker-owned security cooperative building self-hostable tools that put individuals back in control of their data, devices, and identity.**

This monorepo contains the source for all Mithril products. Every product is dual-licensed: **AGPL v3** (free, forever) and **Commercial** (for hosted-service operators who don't want to release their modifications). See [LICENSE](LICENSE).

---

## Products

| Product | What it does | Status | Link |
|---------|--------------|--------|------|
| **GhostOut** | Discover and remove your data from data brokers (GDPR/CCPA opt-out automation) | Production-ready, 25/25 tests | [`Projects/GhostOut/`](Projects/GhostOut) |
| **CodeHunter** | Bug bounty research platform with RAG-powered vulnerability intelligence | MVP | [`Projects/CodeHunter/`](Projects/CodeHunter) |
| **RedFlag** | Real-time threat exposure monitoring (breach, dark web, spear-phishing, agent observer) | Production-ready, 59/59 tests | [`Projects/RedFlag/`](Projects/RedFlag) |
| **Warden** | Self-hosted host IDS with eBPF (merged IronGate) | Built, 12/12 tests | [`Projects/Warden/`](Projects/Warden) |
| **Sentinel** | Privacy-first SIEM (OCSF normalization, Sigma detection, MITRE mapping) | Built | [`Projects/Sentinel/`](Projects/Sentinel) |
| **Argus** | Security intelligence platform (CVE feeds, threat monitoring) | MVP, 18/18 tests | [`Projects/Argus/`](Projects/Argus) |
| **CipherGate** | MPC crypto inheritance (2-of-3 threshold, dead man's switch) | Working API, 28/28 tests | [`Projects/CipherGate/`](Projects/CipherGate) |
| **StealthRoute** | Decentralized privacy network routing (Ed25519 + Kademlia DHT + onion) | Built, 58/58 tests | [`Projects/StealthRoute/`](Projects/StealthRoute) |
| **PasskeyVault** | Zero-knowledge password manager (WebAuthn + Argon2id + AES-256-GCM) | MVP | [`Projects/PasskeyVault/`](Projects/PasskeyVault) |
| **ThreatScan** | 5-layer pre-execution file scanner (VT + ClamAV + AST + LLM + YARA) | Built | [`Projects/ThreatScan/`](Projects/ThreatScan) |
| **ForgeBench** | On-demand AI code stress testing (27 anti-patterns) | Built | [`Projects/ForgeBench/`](Projects/ForgeBench) |

See [`Projects/ROADMAP.md`](Projects/ROADMAP.md) for the full status and the **virtuous cycle architecture** showing how products share data.

---

## Quick start

### I want to self-host a single product

Each product has its own `README.md` and `pyproject.toml` in `Projects/<product>/`. Example — GhostOut:

```bash
cd Projects/GhostOut
cp .env.example .env  # then edit secrets
pip install -e .
ghostout serve --port 8001
```

### I want to run the whole platform

See [`DEPLOYMENT_GUIDE.md`](DEPLOYMENT_GUIDE.md) for the shared infrastructure (LiteLLM + n8n + MySQL + Telegram) and per-product setup.

### I want to help build

See [`CONTRIBUTING.md`](CONTRIBUTING.md). The path from contributor → member is spelled out there.

---

## The cooperative

**Mithril is not a company. It is a cooperative.** Every person who builds Mithril products is an owner. Every owner has a voice. We don't take VC funding, we don't sell user data, we don't run ads. Revenue (from commercial licenses + support contracts) flows to the people building the tools.

Read [`MithrilDesign.md`](MithrilDesign.md) for the full mission, governance model, revenue philosophy, and security principles.

### Decision-making

- **Product roadmap** → core team + community input, simple majority
- **Pricing / open-source policy / bylaws** → all worker-owners, supermajority (2/3 or 3/4)
- **Membership changes** → consensus

### Why a cooperative?

The security industry has a structural conflict of interest: most vendors profit from fear, and customers can't audit what the vendors actually do with their data. **If the people building the tools also own the tools, and the users have a voice in how the tools are built, the incentives align.** That's the bet.

---

## Security

Found a vulnerability? **Do not open a public issue.** Email **security@mithrilsecurity.coop** or use GitHub's "Report a vulnerability" button. See [`SECURITY.md`](SECURITY.md) for our disclosure policy, supported versions, and the Hall of Fame.

The most recent full audit is at [`Documents/Mithril/audit-2026-07-08.md`](Documents/Mithril/audit-2026-07-08.md). We publish audits because **transparency is a feature, not a liability.**

---

## License

**AGPL v3 + Commercial dual license.** See [`LICENSE`](LICENSE).

- **Individuals, researchers, journalists, activists, non-profits** → AGPL v3, free, forever. Self-host, fork, modify.
- **Commercial hosted-service operators** → Commercial License required if you don't want to release your modifications.

Contact **license@mithrilsecurity.coop** for commercial licensing.

---

## Community

- **GitHub Issues** — bug reports, features
- **GitHub Discussions** — design questions, ideas
- **Email** — security@, conduct@, license@ (see SECURITY.md / CONTRIBUTING.md)
- **Monthly community call** — time TBD, recorded, public

---

## Mission

> **Security. Privacy. Sovereignty.**

The incentives of ownership shape the products that get built.

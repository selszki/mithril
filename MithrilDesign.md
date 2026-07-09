# MITHRIL Security Cooperative — Design Document

> **Mission:** Security. Privacy. Sovereignty.
> **Ethos:** The incentives of ownership shape the products that get built.
> **Structure:** Worker-owned cooperative — every builder is an owner.

---

## 1. Why MITHRIL Exists

### The Problem

The security industry has a structural conflict of interest: most vendors profit from fear, and their customers can't audit what the vendors are actually doing with their data. Enterprise security tools are black boxes. Privacy tools are often surveillance tools in disguise. The people who most need security — journalists, activists, researchers, small organizations — are priced out of enterprise tooling.

### MITHRIL's Bet

If the people building the tools also own the tools, and the users of the tools also have a voice in how the tools are built, then the incentives align. This is why MITHRIL is a worker cooperative. Every person who builds MITHRIL products is an owner. Every owner has a voice.

### What This Means for Product Design

1. **No ads, no data selling, no surveillance capitalism** — ever
2. **Self-hostable by default** — users own their infrastructure
3. **Open source under AGPL** — transparency is a feature, not a liability
4. **Transparent pricing** — no hidden enterprise "call us for pricing" traps
5. **Community auditability** — anyone can inspect the code

---

## 2. Product Portfolio

```
GhostOut         Privacy & data broker erasure
RedFlag         Surface & dark web monitoring
Warden          Device posture & integrity
CodeHunter      Bug bounty intelligence (Argus external)
CipherGate      E2E encrypted file sharing
StealthRoute    Privacy network routing
Sentinel        Enterprise threat intelligence
```

### Product Matrix

| Product | Core User | Threat Model | Data Collected | Revenue Model |
|---------|----------|-------------|----------------|--------------|
| GhostOut | Privacy-conscious individuals | Surveillance, data brokers | Zero (self-hosted) | Subscription |
| RedFlag | Researchers, small orgs | Brand damage, credential leaks | Email hashes only | Subscription |
| Warden | Security teams | Device compromise | Device posture signals | Per-device license |
| CodeHunter | Bug bounty researchers | Vuln intelligence gaps | Scan results (encrypted) | Freemium |
| CipherGate | Everyone | File interception, provider access | Zero (E2E) | Storage tier |
| StealthRoute | Activists, journalists | Network surveillance | Zero (no logs) | Subscription |
| Sentinel | Enterprise | Advanced threats | Aggregated telemetry | Tiered subscription |

---

## 3. MITHRIL Design Checklist

Apply to every product, every proposal, every architectural decision.

```
[ ] Does this increase individual sovereignty?
    → Does the user own their data, infrastructure, and identity?
    → Can they self-host it? Can they leave with their data?

[ ] Does AI augment rather than replace human judgment?
    → Does it flag and suggest, or does it decide and act autonomously?
    → Is there always a human in the loop for critical decisions?

[ ] Are there multiple layers of defense?
    → No single point of failure
    → Defense in depth — if one layer fails, others catch it

[ ] Could this be open source?
    → Why would we NOT open source this?
    → Is there a legitimate competitive or security reason to close it?

[ ] What is the failure mode?
    → What happens when this product fails?
    → Does it fail safely (deny by default) or fail dangerously (leak, expose)?

[ ] Is this revenue model sustainable without surveillance capitalism?
    → Direct payment (subscription, license, donation)
    → No advertising, no data monetization, no VC growth-hacking pressure
```

---

## 4. Revenue Model Philosophy

MITHRIL uses **dual licensing** as its primary sustainability mechanism:

```
AGPL (open source, free forever)
    ↓  self-host, inspect, contribute, fork
Commercial License (paid, supports development)
    ↓  for organizations that want hosted service + support
```

**Why this works for MITHRIL:**
- Individual researchers and privacy-conscious users get tools they can self-host for free
- Organizations that need hosted infrastructure and support pay commercially
- Worker-ownership means revenue flows to the people building the tools, not outside investors

**What we won't do:**
- ❌ VC-backed growth-at-all-costs monetization
- ❌ Freemium that funnels data to a "free" product that monetizes users
- ❌ "Contact us for pricing" enterprise traps that exclude small teams
- ❌ Advertising or sponsored placements
- ❌ Selling user data or "anonymized" analytics

---

## 5. Cooperative Governance

### Ownership Structure

All MITHRIL workers are worker-owners. Key decisions require consensus or supermajority vote.

### Decision Rights

| Decision | Who Decides | Threshold |
|----------|-------------|-----------|
| Product roadmap | Core team + community input | Simple majority |
| Pricing changes | All worker-owners | Supermajority (2/3) |
| Open source policy | All worker-owners | Supermajority (2/3) |
| New product launch | Core team | Simple majority |
| Membership changes | All worker-owners | Consensus |
| Bylaw changes | All worker-owners | Supermajority (3/4) |

### Community Role

- **Contributors** — people who contribute code, docs, or community work
- **Members** — contributors who have been granted membership by vote
- **Members have voice** — in product direction, priorities, and governance
- **Members do not have equity** — membership ≠ ownership stake (by design)

### Sustainability Without VC

MITHRIL's model doesn't require outside capital because:
1. Worker-owners fund operations from revenue
2. No growth-hacking pressure from investors
3. Cooperatives can access mission-aligned grants and loans
4. Open source community reduces development costs

---

## 6. Shared Infrastructure

All MITHRIL products share the same infrastructure primitives:

```
┌─────────────────────────────────────────────────────────┐
│                    MITHRIL Stack                         │
├─────────────────────────────────────────────────────────┤
│  LiteLLM (claude-primary, qwen-primary)   — AI layer   │
│  n8n (automation.elevatedautomationco.com) — workflows │
│  MySQL (DigitalOcean)                    — persistence │
│  Supabase                               — secrets store  │
│  Telegram Bot                           — alerts        │
│  MacScan API (:8765)                    — scanning     │
│  Hetzner VPS (Coolify)                  — hosting      │
└─────────────────────────────────────────────────────────┘
```

**Rule:** MITHRIL products do NOT build their own databases, auth systems, or AI infrastructure. They use the shared stack.

---

## 7. Data Classification

| Class | Description | Examples | Retention |
|-------|-------------|----------|-----------|
| **ZERO** | Data the server never sees or stores | Vault contents, file contents, passwords | N/A |
| **ENCRYPTED** | Data stored but always encrypted at rest | Vault blobs, scan results, community findings | Duration of account |
| **Pseudonymous** | Data that can identify a user only with additional info | Email → user_id mapping, API keys | Duration of account |
| **Aggregated** | Data that cannot identify individuals | CVE statistics, scanner usage patterns | Indefinite |
| **Public** | Data deliberately published | Open source code, public advisories | Indefinite |

**Principle:** Default to ZERO. Only collect what you must. Delete what you don't need.

---

## 8. Product Interconnections

```
GhostOut ─────────────────────────────────────────────────────────
  │  User data broker opt-out → contributes to RedFlag brand monitoring
  │  Breach detection → feeds into user's GhostOut dashboard
  │
RedFlag ──────────────────────────────────────────────────────
  │  Brand/email monitoring → feeds into Sentinel alerting
  │  Credential breach → triggers GhostOut alerts for same user
  │
Warden ────────────────────────────────────────────────────
  │  Device posture → factors into RedFlag risk scoring
  │  Device trust → factors into CipherGate access control
  │
CodeHunter ───────────────────────────────────────────────
  │  Vulnerability patterns → feeds into GhostOut scanning rules
  │  CISA KEV data → shared across all products
  │
CipherGate ────────────────────────────────────────────
  │  E2E encrypted files → shared via RedFlag secure sharing
  │  Access logs → fed into Sentinel audit trail
  │
StealthRoute ──────────────────────────────────────────
  │  Network traffic → anonymized patterns inform RedFlag
  │  Activist/journalist users → protected by GhostOut
  │
Sentinel ──────────────────────────────────────────────
  │  Aggregates signals from all products
  │  Enterprise dashboard across all MITHRIL products
  │  MITHRIL Design Review for all proposals
```

---

## 9. Security Principles

### Per-Product Security Posture

1. **Defense in depth** — each product has independent security layers
2. **Fail safely** — errors deny access by default
3. **Least privilege** — each component has only the access it needs
4. **No trusted third parties** — all crypto is client-side where possible
5. **Transparent incidents** — breaches are disclosed within 72 hours

### Shared Security Standards

- All server-to-server communication: TLS 1.3 minimum
- All secrets: environment variables (no hardcoding)
- All user data at rest: AES-256-GCM or ChaCha20-Poly1305
- All key derivation: Argon2id (memory-hard, GPU-resistant)
- All authentication: passkeys or passphrase + TOTP (no SMS fallback)
- All APIs: bearer token auth with rate limiting
- All logs: no plaintext secrets, no PII in logs

---

## 10. Community Model

### How Contributors Join

1. Find a bug or improvement in any MITHRIL product
2. Open a GitHub issue or PR
3. Core team reviews + provides feedback
4. If accepted and merged → contributor badge
5. After meaningful contributions → membership vote

### How We Support Contributors

- Public roadmap (not all features, but priorities)
- Public decision logs for major architectural decisions
- GitHub discussions open to anyone
- Monthly community calls (video, recorded, public)
- Contributor swag (for significant contributions)

### What Contributors Get

- Voice in product direction (via GitHub discussions + community calls)
- Public recognition (contributors page on MITHRIL site)
- Membership vote eligibility (after sustained contribution)
- Free access to commercial features (for significant contributors)

---

## 11. Naming Convention

Products are named for what they protect or enable:

| Product | Name Origin | Protection |
|---------|-------------|------------|
| GhostOut | Ghost + Out | Disappear from the internet |
| RedFlag | Red flag raised | Warnings, alarms, threats |
| Warden | Guardian, jailer | Device integrity, access control |
| CodeHunter | Hunter + Code | Vulnerability intelligence |
| CipherGate | Cipher + Gateway | Encrypted file sharing |
| StealthRoute | Stealth + Routing | Network anonymity |
| Sentinel | Watchful guard | Threat intelligence |

---

## 12. What Gets Open Sourced

### Open by Default

- All core product code (AGPL)
- All scanner adapters and normalization schemas
- All community tools and workflows
- This design document
- All public-facing documentation

### Closed (Commercial License)

- Hosted infrastructure and operational overhead
- Enterprise reporting and analytics
- SLA-backed support contracts
- Custom integrations and consulting

### Never Closed, Never Monetized

- User data of any kind
- Aggregated anonymized data (if we ever use it, we publish it)
- The design checklist and governance documents

---

## 13. Failure Modes & Crisis Response

### Scenario: Server Breach

**What happens:**
1. All affected users notified within 72 hours
2. Full technical disclosure of what was accessed
3. Forensic audit published publicly
4. No regulatory theater — MITHRIL cooperatively decides remediation

**Why MITHRIL survives this:**
- Zero-knowledge architecture means even a breached server reveals nothing decryptable
- User data minimization means there's less to breach
- Community-owned transparency means no cover-ups possible

### Scenario: Worker-Owner Leaves

**What happens:**
1. Voting stake transferred per cooperative bylaws
2. Codebase access revoked within 24 hours
3. No golden handcuffs — this is by design

### Scenario: Community Disagreement

**What happens:**
1. Decision documented with full rationale
2. Minority position recorded in decision log
3. Objectors have 30 days to file formal dissent
4. Supermajority can revisit any decision

---

*This document is open source. Fork it. Improve it. Hold us to it.*
*Questions? Open a GitHub discussion.*

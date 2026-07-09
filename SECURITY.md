# Security Policy

> **Mithril is a security cooperative.** Security is not a feature — it is the product.

---

## Reporting a vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.** This includes issues in any product in this repository (GhostOut, CodeHunter, Argus, RedFlag, Sentinel, Warden, CipherGate, StealthRoute, PasskeyVault, ThreatScan, ForgeBench) and any shared infrastructure (MithrilUnifiedIdentity, etc.).

### How to report

Email **security@mithrilsecurity.coop** with:

1. **Description** — what's the vulnerability?
2. **Affected product and version** — e.g. `GhostOut v0.4.1`
3. **Reproduction steps** — minimal example, command, or script
4. **Impact** — what can an attacker do? Who is affected?
5. **Disclosure preference** — credit / anonymous / coordinated timing
6. (Optional) **PGP key** — for sensitive disclosures

You can also report via GitHub's private security advisory feature: **Report a vulnerability** button on the Security tab.

### What to expect

| Stage | Timeline |
|-------|----------|
| **Acknowledgement** | within 72 hours |
| **Triage & severity assessment** | within 7 days |
| **Fix released** — high/critical | within 30 days |
| **Fix released** — medium/low | next regular release cycle |
| **Public CVE** (if applicable) | coordinated with you, after fix is released |
| **Credit** | in security advisory and Hall of Fame (unless anonymous) |

---

## Supported versions

Until the cooperative formally launches a bug bounty program, the following policy applies:

| Version | Status | Security updates |
|---------|--------|------------------|
| `main` branch (latest) | active development | yes |
| Latest release tag | current | yes |
| Older releases | unsupported | no |

Once the bug bounty program launches, supported versions will be tied to a specific window (e.g. "supported for 12 months from release").

---

## Security design principles

Every Mithril product follows the **MITHRIL Design Checklist** ([MithrilDesign.md](MithrilDesign.md)):

1. **Sovereignty first** — does this give users more control?
2. **AI as amplifier** — does this augment, not replace, human judgment?
3. **Defense in depth** — are there multiple layers?
4. **Open by default** — why would we NOT open source this?
5. **Failure mode analysis** — does it fail safely (deny by default)?

### Product security standards

All products in this repository must meet:

- **Auth on all mutating endpoints** — unauthenticated POST/PUT/DELETE/PATCH → 401
- **Secrets in env vars only** — never hardcoded, never in `.env` (use `.env.example` as a template only)
- **TLS 1.3 minimum** for all server-to-server
- **Encryption at rest** — AES-256-GCM or ChaCha20-Poly1305 for sensitive blobs
- **Key derivation** — Argon2id (memory-hard, GPU-resistant)
- **Authentication** — passkeys or passphrase + TOTP (no SMS fallback)
- **APIs** — bearer token + rate limiting
- **Logs** — no plaintext secrets, no PII

See `Documents/Mithril/audit-2026-07-08.md` for the most recent audit results.

---

## Audit history

| Date | Scope | Findings | Report |
|------|-------|----------|--------|
| 2026-07-08 | Full repo, all products, pre-public-launch | 28 findings (1 critical, 6 high, 12 medium, 9 low) | [Documents/Mithril/audit-2026-07-08.md](Documents/Mithril/audit-2026-07-08.md) |
| 2026-05-01 | Pre-prod hardening | Several auth gaps fixed | see PROGRESS.md |

---

## Recognition

Researchers who report valid vulnerabilities will be credited in:

1. The security advisory (unless they prefer anonymity)
2. The Mithril Security Hall of Fame (this file, updated quarterly)
3. A small paid bounty once the program is funded (we are a worker cooperative — funding is a work in progress; this is a sincere commitment, not a marketing promise)

### Hall of Fame

_Pending first valid report. To be updated quarterly._

---

## Out of scope

The following are **not** considered security vulnerabilities:

- Volumetric DoS (we are not a CDN; use rate limiting at the edge)
- Self-XSS (paste your own payload in your own browser is not our problem)
- Issues in third-party dependencies that have no exploitable path in our code (please still report — we'll upstream)
- Theoretical vulnerabilities without a concrete attack path
- "Best practice" recommendations without a specific exploitable issue
- Findings from automated scanners that don't survive manual triage

If you're unsure whether something is in scope, ask first at **security@mithrilsecurity.coop**.

---

_Last updated: 2026-07-08_

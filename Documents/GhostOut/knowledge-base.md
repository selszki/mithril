# GhostOut — Product Knowledge Base

## Product Identity

**Name:** GhostOut
**Parent:** Mithril Security Cooperative
**Type:** Privacy erasure tool (data broker removal, digital footprint elimination)
**License:** AGPL (open) / Commercial (dual-license)

**Core concept:** Individual data sovereignty through automated erasure. Remove user's digital footprint from data brokers, people search sites, and surveillance databases.

---

## What GhostOut IS

- **Data broker identification and removal** — scanning known broker sites, generating and sending legal removal requests (GDPR/CCPA/CPRA/BSI)
- **Digital footprint elimination** — identifying where user data exists across the open web and dark web leaks
- **Privacy tool integration** — works alongside Tor, Signal, VPN, etc.
- **Automated persistence monitoring** — re-checking broker sites periodically to ensure data stays removed

---

## Core Workflow

1. **Discovery** — User provides identifiers (name, email, phone, address). GhostOut scans known broker sites for matching profiles.

2. **Erasure Request Generation** — For each discovered broker, generate legally-compliant removal requests:
   - GDPR (EU) — Article 17 Right to Erasure
   - CCPA/CPRA (California) — opt-out rights
   - BSI (Vermont) — data broker registration + removal
   - Generic opt-out for sites without specific legal framework

3. **Submission & Tracking** — Track which requests were sent, response deadlines, and outcomes. Handle broker's verification requirements.

4. **Re-appearance Monitoring** — Broker sites often re-list after removal. GhostOut re-scans periodically and re-files requests automatically.

---

## Target Users

- Privacy-conscious individuals
- High-risk users: journalists, activists, researchers in adversarial environments
- Security professionals who want their info removed before OSINT research

---

## MITHRIL Ethos Alignment

- **Sovereignty first** — User owns their data, GhostOut is a tool for the user, not a data collection point
- **Self-hostable** — The core engine should be runnable by the user on their own infrastructure
- **Open by default** — Removal request templates and workflows should be open source
- **Defense in depth** — Multiple mechanisms: legal requests, technical checks, continuous monitoring

---

## Technical Notes

- No active scanning of target systems (passive OSINT only)
- No browser automation that could be detected/blocked
- Email/phone identifiers handled with care — minimal logging, encrypted storage
- Removal requests sent from user's own email (not GhostOut infrastructure) to maximize legal standing

---

## GhostOut vs Argus vs CodeHunter

| Product | Purpose |
|---------|---------|
| **GhostOut** | Personal privacy — remove YOUR data from broker sites |
| **Argus** | Security intelligence — monitoring for YOUR domain/asset exposure |
| **CodeHunter** | Bug bounty research — finding vulnerabilities in code YOU're reviewing |

---

*Last updated: 2026-04-20 | Source: Mithril_Company_Overview-ab9a0dd6c78f.docx*
# MITHRIL Security Cooperative — Workspace Knowledge Base

**Mission:** Security. Privacy. Sovereignty.

**Structure:** Worker-owned cooperative (not VC-backed)
**License model:** Dual-license — AGPL (open source) → Commercial (sustainability)

---

## Products

### GhostOut
Privacy erasure tool. Data broker identification and removal, digital footprint elimination.
- Target: individuals, high-risk users (journalists, activists)
- Ethos: user owns their data, GhostOut is a tool not a data collector

### CodeHunter
Bug bounty research platform. RAG-powered vulnerability intelligence layer for VS Code.
- Target: security researchers, bug bounty hunters
- Parent: Argus security intelligence platform
- Tech: FastAPI + Qdrant + BGE-M3 + LiteLLM + VS Code extension

### Argus
Security intelligence platform. Threat monitoring, CVE feeds, alerting.
- Target: organizations and individuals monitoring their attack surface
- Integrates with: n8n, LiteLLM, existing Mithril infra

---

## Business Model

**Dual-license pattern:**
- AGPL: anyone can self-host, inspect, modify
- Commercial: funds infrastructure + development, provides managed service

**Target segments:**
1. Security researchers who want tooling and can't afford breaches
2. Organizations with sensitive IP who need security tools
3. Press freedom organizations and journalists in adversarial environments

---

## Infrastructure (Do Not Rebuild)

- LiteLLM: claude-primary (Claude Sonnet), qwen-primary (Qwen)
- n8n: automation.elevatedautomationco.com (Telegram bot existing)
- MySQL: DigitalOcean (add tables, don't provision)
- Supabase: fallback secrets store
- Telegram bot: existing token, reuse for alerts
- MacScan API: port 8765 (don't conflict)
- Hetzner VPS: Docker via Coolify

---

## MITHRIL Design Checklist

Apply to every proposal:
1. Does this increase individual sovereignty?
2. Does AI augment rather than replace human judgment?
3. Are there multiple layers of defense?
4. Could this be open source?
5. What is the failure mode?

---

*Last updated: 2026-04-20*
# MITHRIL Product Roadmap — Implementation & Improvement Plan

> **Principle:** Ship refined, complete cores — not large feature sets wrapped in bugs. Each product gets one focused improvement cycle. The virtuous cycle: stabilize → harden → extend.

---

## Terminology

| Term | Meaning |
|------|---------|
| **Cycle** | One focused development session per product (~1 week) |
| **Refined** | Compiles clean, tests pass, docs complete, security hardened |
| **Core complete** | All spec features implemented, no TODOs in core paths |
| **Virtuous cycle** | Each refinement unlocks improvements in dependent products |

---

## 🚦 Phase 0 — Security Hardening (All Products)

**Priority:** Immediate. No product should be deployed with unauthenticated mutating endpoints.

### Auth Gap Map

| Product | Critical Auth Gaps | Fix Required |
|---------|-------------------|--------------|
| **StealthRoute** | `POST /credits/{user_id}/grant` (unauthenticated credit creation), `POST /settle`, `GET /audit` | Bearer token auth on all mutating endpoints |
| **CipherGate** | `POST /wallet/create` (unauthenticated wallet creation), `GET /ceremony`, `GET /events` | API key auth on all endpoints |
| **Warden** | `GET /alerts` returns 200 unauthenticated | API key middleware |
| **IronGate** | `GET /alerts` returns 200 unauthenticated | API key middleware |
| **Sentinel** | `GET /alerts` returns 200 unauthenticated | API key middleware |
| **Argus** | `/alerts`, `/alerts/summary`, `/monitor/status` → 500 (init_db race) | Lazy DB init on all endpoints |
| **RedFlag** | `POST /keys`, `POST /phishing/analyze`, `POST /observer/agents/dormant/alert` unauthenticated | Auth middleware on all mutating routes |

### Shared Auth Pattern

All products should implement the **same auth pattern** used in GhostOut and RedFlag:

```python
# Middleware: check X-API-Key header OR Authorization: Bearer <SSO JWT>
# All mutating endpoints require auth; GET endpoints default to auth (opt-out = explicit)
```

**Deliverable per product:** One auth middleware file, applied to all routes. Smoke test confirms unauthenticated requests return 401.

---

## 🔴 Phase 1 — Stabilize Core Products (Cycles 1–3)

Goal: All Phase 1 products achieve **refined** status (all spec features, all tests passing, all security gaps closed).

---

### Cycle 1a — GhostOut (Refined → Production Ready)

**Current:** 25/25 tests passing, SSO integrated, CLI + reports complete.

**Goal:** Production-hardened, no TODOs, full monitoring.

| # | Task | Description |
|---|------|-------------|
| 1 | **DB migration system** | Alembic migrations for schema versioning; `ghostout db upgrade` command |
| 2 | **Removal letter delivery tracking** | Track_sent_at, delivery_status, retry logic for email delivery |
| 3 | **Webhook on completion** | `POST <url>` when removal campaign completes or hits broker |
| 4 | **Periodic rescan** | Configurable recheck interval per broker (30/60/90 days) |
| 5 | **Audit log** | Immutable log of all scan/removal/monitor actions (append-only SQLite table) |
| 6 | **Smoke test suite** | Expand from 25 → 40 tests: all endpoints, auth, edge cases |

**Success metric:** Zero breaking changes in 6 months, <0.1% failed removal attempts.

**Virtuous cycle output:** GhostOut audit log → feeds into RedFlag as threat signal (broker exposure = alert).

---

### Cycle 1b — RedFlag (Refined → Production Ready)

**Current:** 59/59 tests passing, all phases complete, SSO integrated.

**Goal:** Production-ready with monitoring and operational tooling.

| # | Task | Description |
|---|------|-------------|
| 1 | **DB init race fix** | Lazy `init_db()` on every request, not just startup ( Argus pattern) |
| 2 | **Rate limit fixes** | slowapi per-endpoint limits; burst vs sustained |
| 3 | **Health dashboard endpoint** | `GET /health/detailed` — DB age, scan queue depth, last successful scan, chroma status |
| 4 | **Alert export** | `GET /alerts/export?format=csv\|json` — for compliance reporting |
| 5 | **Webhook retry queue** | Failed webhook deliveries queued and retried with exponential backoff |
| 6 | **ChromaDB migration** | Schema versioning for vector DB; hot-reload without data loss |
| 7 | **Smoke test → 65** | Add SSO auth tests, webhook delivery tests, regression detection tests |

**Success metric:** 99.5% uptime, alert delivery < 30s after scan completion.

**Virtuous cycle output:** RedFlag agent_monitor → feeds into Warden (agent anomaly = Warden alert).

---

### Cycle 2a — Warden (Refined → Production Ready)

**Current:** 12/12 tests passing, eBPF probe working, 6 detection rules.

**Goal:** Production-hardened HIDS with auth + operational tooling.

| # | Task | Description |
|---|------|-------------|
| 1 | **Auth middleware** | API key on all endpoints (critical security gap) |
| 2 | **Sigma rule reload without restart** | `POST /config/reload` actually reloads YAML from disk |
| 3 | **Event retention policy** | Auto-prune events older than 30/60/90 days (configurable) |
| 4 | **Multi-host coordination** | Warden agents register to a central coordinator; unified alert view |
| 5 | **Sigma YAML import/export** | Load community Sigma rules, export custom rules |
| 6 | **OPSEC essentials** | Rule: never log full command args (could contain secrets); redact /proc/*/environ reads |
| 7 | **Smoke test → 20** | Add auth tests, rule reload tests, event retention tests |

**Success metric:** eBPF probe stable for 30+ days without restart, sub-second alert latency.

**Virtuous cycle output:** Warden syscall events → feeds into Sentinel (host IDS → SIEM correlation).

---

### Cycle 2b — Sentinel (Refined → Production Ready)

**Current:** 20 routes, OCSF normalization, no auth, no tests.

**Goal:** Functional SIEM with working log ingestion and basic correlation.

| # | Task | Description |
|---|------|-------------|
| 1 | **Auth middleware** | API key on all endpoints (critical security gap) |
| 2 | **Lazy DB init** | `init_db()` called on first request, not just lifespan startup |
| 3 | **Working collectors** | At minimum: one working collector (file-based log tailing or syslog) |
| 4 | **OCSF event validation** | Pydantic models for all OCSF event classes actually used |
| 5 | **Alert routing** | Telegram + email routing from detection rules |
| 6 | **Sigma rule import** | Load external Sigma YAML rules into the rule store |
| 7 | **Smoke tests** | 15 tests: collector cycle, normalization round-trip, detection trigger, alert routing |
| 8 | **Dashboard seed** | React dashboard with basic alert timeline + source breakdown |

**Success metric:** Ingest 10K events/min without dropping; correlation finds real attack patterns.

**Virtuous cycle output:** Sentinel correlated alerts → feeds into Argus (SIEM → threat intel correlation).

---

## 🟡 Phase 2 — Complete MVP Products (Cycles 3–5)

Goal: All Phase 2 products achieve **core complete** status.

---

### Cycle 3a — Argus (MVP Complete)

**Current:** 18/18 tests passing, feeds working, but auth missing + init_db race.

**Goal:** Production CVE intelligence platform with working alerts.

| # | Task | Description |
|---|------|-------------|
| 1 | **Auth middleware** | API key on all endpoints; same pattern as GhostOut |
| 2 | **Lazy DB init everywhere** | `init_db()` called on every route, not just startup |
| 3 | **Enrichment retry with backoff** | 3 attempts with exponential backoff; dead-letter after 3 failures |
| 4 | **n8n ingestion pipeline** | Validated n8n workflow for each feed (NVD, GHSA, OSV, CISA KEV, EPSS) |
| 5 | **Alert history pruning** | Auto-prune alerts older than 90 days |
| 6 | **Dashboard seed** | Basic React dashboard: CVE list, severity breakdown, alert history |
| 7 | **Smoke tests → 25** | Add auth tests, enrichment retry tests, alert dedup tests |
| 8 | **Health endpoint enhancement** | Per-feed status: last_fetch_at, last_success_at, failures |

**Success metric:** All 5 feeds ingesting within 1 hour of CVE publication; alert latency < 5 min.

**Virtuous cycle output:** Argus findings → feeds into CodeHunter (vulnerability intelligence for research).

---

### Cycle 3b — CodeHunter (MVP Complete)

**Current:** 48 .py files, RAG pipeline, VS Code extension, semgrep rule gen, EPSS integration.

**Goal:** Production bug bounty research platform with working scanner pipeline.

| # | Task | Description |
|---|------|-------------|
| 1 | **Production API auth** | Bearer token auth, rate limiting per tier (100/1000 req/hr) |
| 2 | **Scanner adapter completion** | All 4 adapters (Semgrep, Bandit, Trivy, Gitleaks) fully implemented + tested |
| 3 | **Qdrant hybrid search** | Working dense+sparse hybrid search with RRF |
| 4 | **Report generator** | Structured CVSS-scored report generation via LiteLLM |
| 5 | **Community trust pipeline** | MySQL schema + trust scoring algorithm implemented |
| 6 | **MCP server** | FastMCP SSE server with all 5 tools working |
| 7 | **VS Code extension** | Scope manager + inline decorations + findings sidebar, all functional |
| 8 | **Docker compose** | Full stack: API + Redis + Qdrant + MySQL, one-command deploy |
| 9 | **Smoke tests → 20** | Scanner adapters, RAG query, report generation |

**Success metric:** Researcher can go from `git clone` to first finding in < 30 minutes.

**Virtuous cycle output:** CodeHunter findings → feeds into RedFlag (code vulnerability = alert).

---

### Cycle 4a — ForgeBench (Core Complete)

**Current:** 17 .py files, 27 anti-patterns, scoring engine, CLI + API, 3 smoke tests.

**Goal:** Production code quality scanner with working regression integration.

| # | Task | Description |
|---|------|-------------|
| 1 | **TypeScript detector** | Replace placeholder with working `esprima` or `@typescript-eslint/typescript-estree` parser |
| 2 | **GitHub Actions CI template** | `.github/workflows/scan.yml` — paste into any repo for automated scanning |
| 3 | **HTML report polish** | Interactive filtering, severity breakdown charts, code snippets with syntax highlighting |
| 4 | **Regression mode end-to-end** | `--regression --ref-db` fully reads RedFlag DB, produces valid report |
| 5 | **CI/CD integration** | GitHub App bot that comments PRs with findings (no secret needed for public repos) |
| 6 | **Smoke tests → 15** | All 27 patterns detected, scoring formula correct, all report formats valid |

**Success metric:** 100% of ForgeBench patterns produce 0 false negatives on known buggy code samples.

**Virtuous cycle output:** ForgeBench scores → feeds into RedFlag (agent code quality = agent_monitor alert).

---

### Cycle 4b — PasskeyVault (Core Complete)

**Current:** 5 .py files (MVP skeleton), WebAuthn + vault, auth endpoints.

**Goal:** Self-hosted password manager with working passkey auth and vault sync.

| # | Task | Description |
|---|------|-------------|
| 1 | **Passkey registration + assertion** | `python3-fido2` integration: credential creation + assertion verification working |
| 2 | **Argon2id fallback** | Master key derivation from passphrase via `argon2-cffi` |
| 3 | **Vault encryption** | AES-256-GCM vault blob encryption/decryption with client-proven key |
| 4 | **Device sync** | Per-device encrypted vault key delivery; device registration/deletion |
| 5 | **Entry CRUD** | Full entry management: username, password, TOTP, notes, URLs |
| 6 | **CLI management tool** | `passkeyvault` CLI: vault unlock, entry add/list/get, device manage |
| 7 | **Smoke tests → 15** | Passkey flow, vault encrypt/decrypt, device sync, entry CRUD |

**Success metric:** User can register a passkey, add 3 entries, register a second device, and decrypt vault on that device.

**Virtuous cycle output:** PasskeyVault → potential RedFlag integration (vault compromise monitoring).

---

## 🟠 Phase 3 — Advance Speculative Products (Cycles 5–7)

Goal: Move from spec/design toward working prototypes.

---

### Cycle 5 — StealthRoute (Working Prototype)

**Current:** 58/58 tests passing, cryptographic primitives complete, FastAPI control plane.

**Goal:** Two-node mesh that actually routes traffic through a relay.

| # | Task | Description |
|---|------|-------------|
| 1 | **Real WireGuard integration** | Replace simulated overlay with actual WireGuard; `wg` CLI interface |
| 2 | **Two-node relay** | Node A connects to Node B via DHT lookup; traffic relayed successfully |
| 3 | **Obfuscation working** | TLS/WebRTC obfuscation — packet size + header patterns match real traffic |
| 4 | **Credit ledger on-chain** | Credits tracked in smart contract on Arbitrum testnet |
| 5 | **Credit system end-to-end** | Relay earns credits → settles → exit node receives, all on testnet |
| 6 | **Docker one-command node** | `docker run mithril/stealthroute --mesh-id <id>` — auto-joins mesh |
| 7 | **Smoke tests → 65** | All existing tests + relay integration + credit settlement |

**Success metric:** Two nodes on different networks establish relay connection within 60 seconds of startup.

---

### Cycle 6 — CipherGate (Working Prototype)

**Current:** 28/28 tests passing, API skeleton, check-in engine.

**Goal:** Two-party MPC key ceremony that actually produces a threshold key.

| # | Task | Description |
|---|------|-------------|
| 1 | **MPC GG20 ceremony API** | Two-party key generation producing 2-of-3 shares |
| 2 | **Hardware wallet enrollment** | Ledger/Trezor via HWI bitcoind interface |
| 3 | **Proof-of-life check-in** | Zero-knowledge aliveness proof (server verifies timestamp without seeing content) |
| 4 | **Recipient list + smart contract** | Solidity will contract on Arbitrum Goerli; configurable delay |
| 5 | **Dead man's switch timer** | 30/60/90 day configurable timeout; grace period before execution |
| 6 | **Emergency recovery** | Any 2-of-3 shards reconstructs key; ceremony completion verified |
| 7 | **Smoke tests → 35** | MPC ceremony, check-in, switch trigger, recovery |

**Success metric:** Two parties + Yubikey complete a ceremony; one shard simulates check-in; switch fires after timeout.

---

### Cycle 7 — ThreatScan (SPEC + Core)

**Current:** No SPEC.md, 11 .py files (VirusTotal, AST scanner, LLM screen).

**Goal:** SPEC written, working file scanner, VirusTotal integration.

| # | Task | Description |
|---|------|-------------|
| 1 | **Write SPEC.md** | Define: what ThreatScan IS (static analysis + VirusTotal lookup) vs what it ISN'T (sandboxing, dynamic analysis) |
| 2 | **VirusTotal API integration** | `POST /scan/file` → upload to VT → poll for verdict → return |
| 3 | **AST-based static analysis** | Python AST scanner: malicious import detection, suspicious function patterns, encoded payloads |
| 4 | **LLM verdict enrichment** | LiteLLM → plain-language explanation of why file is malicious |
| 5 | **Auth middleware** | API key on all endpoints |
| 6 | **Smoke tests → 15** | VT polling, AST detection, LLM enrichment, auth |

**Success metric:** Upload `EICAR.com` test file → VT returns positive → alert fired within 60 seconds.

---

## 🔵 Phase 4 — Integration Layer (Cycles 8–10)

Goal: Products talk to each other. Data flows create compounding intelligence.

### Cycle 8 — Unified Alert Bus

| # | Task | Description |
|---|------|-------------|
| 1 | **Shared alert schema** | All products emit `Alert` in the same Pydantic format |
| 2 | **RedFlag as alert aggregator** | Warden, Sentinel, Argus all push alerts to RedFlag → correlated view |
| 3 | **Telegram/SMS unified routing** | All products use the same alert routing (RedFlag alerter) |
| 4 | **Cross-product MITRE mapping** | Warden syscall → MITRE ATT&CK; Argus CVE → MITRE; RedFlag threat → MITRE |

### Cycle 9 — MITHRIL Unified Identity Integration

| # | Task | Description |
|---|------|-------------|
| 1 | **All products register in product_registry** | GhostOut, Warden, Sentinel, StealthRoute, ForgeBench all call `check_product_access_from_claims()` |
| 2 | **SSO dashboard** | Single pane: log in once → access all products user owns |
| 3 | **Shared audit trail** | UnifiedIdentity logs: which product was accessed, by whom, when |
| 4 | **Cross-product auth tokens** | RedFlag API key issued from SSO flow; used across all products |

### Cycle 10 — Data Flow Automation

| # | Task | Description |
|---|------|-------------|
| 1 | **n8n pipeline templates** | One workflow per feed source; each product has validated ingestion |
| 2 | **Argus → CodeHunter** | CVE findings auto-indexed into CodeHunter Qdrant |
| 3 | **Warden → Sentinel** | Syscall events flow into Sentinel for correlation |
| 4 | **GhostOut → RedFlag** | Broker exposure → RedFlag alert (your data found on broker) |
| 5 | **ForgeBench → RedFlag** | Code quality scores → RedFlag agent_monitor regression alerts |
| 6 | **CodeHunter → Argus** | Community findings enrich Argus CVE data |

---

## 🟢 Phase 5 — Community & Open source (Cycles 11–12)

Goal: Ship AGPL releases, build contributor community.

| # | Task | Description |
|---|------|-------------|
| 1 | **All products AGPL licensed** | LICENSE files added; NOTICE files where required |
| 2 | **GitHub public repos** | All refined products published under MITHRIL GitHub org |
| 3 | **Sigma rule community repo** | Warden + Sentinel detection rules as public GitHub repo |
| 4 | **ForgeBench anti-pattern registry** | Public registry at `mithrilsecurityco/forgebench-patterns` |
| 5 | **Bug bounty program launch** | All products in-scope; CodeHunter as the triage platform |
| 6 | **Co-op governance docs** | Member-run governance, voting rights, profit distribution model |

---

## 📊 Prioritization Matrix

| Product | Security | Completeness | Integration Value | Priority |
|---------|----------|--------------|-------------------|----------|
| **StealthRoute** | Critical | High | Medium | 🔴 P0 |
| **CipherGate** | Critical | High | Low | 🔴 P0 |
| **Warden** | Critical | Medium | High | 🔴 P0 |
| **Sentinel** | Critical | Medium | High | 🔴 P0 |
| **Argus** | Medium | High | High | 🟠 P1 |
| **GhostOut** | None | High | Medium | 🟡 P2 |
| **RedFlag** | Medium | High | High | 🟡 P2 |
| **CodeHunter** | Medium | High | High | 🟡 P2 |
| **ForgeBench** | None | Medium | Medium | 🟢 P3 |
| **PasskeyVault** | None | Medium | Low | 🟢 P3 |
| **ThreatScan** | None | Low | Medium | 🟢 P3 |
| **StealthRoute** | None | Low | Medium | 🟢 P3 |

---

## 🎯 Virtuous Cycle Architecture

```
                    ┌─────────────────────────────────┐
                    │     MITHRIL Unified Identity      │
                    │  (SSO, auth, product registry)   │
                    └──────────────┬──────────────────┘
                                   │
          ┌───────────────────────┼───────────────────────┐
          │                       │                       │
    ┌─────▼──────┐          ┌─────▼──────┐          ┌─────▼──────┐
    │  GhostOut  │          │  RedFlag   │          │  Argus     │
    │ (erasure) │          │ (monitor)  │          │ (intel)    │
    └─────┬──────┘          └─────┬──────┘          └─────┬──────┘
          │                       │                       │
          │ broker exposure       │ CVE findings          │ enriched CVE
          │          ┌────────────┴────────────┐         │
          │          │                         │         │
    ┌─────▼──────────▼──────┐          ┌───────▼──────────▼───┐
    │      StealthRoute     │          │      CodeHunter       │
    │    (decentralized)     │          │   (bug bounty RAG)     │
    └───────────────────────┘          └───────────────────────┘

    ┌──────────────────────────────────────────────────────────┐
    │                    Warden + Sentinel                       │
    │            (host IDS + SIEM correlation)                   │
    └───────────────────────────┬──────────────────────────────┘
                                │
                          correlated alert
                                │
                          ┌─────▼──────┐
                          │   RedFlag   │
                          │ (alert hub) │
                          └────────────┘
```

Each product's output becomes another product's input. Every refinement cycle compounds value across the suite.

---

## 📅 Suggested Timeline

| Cycle | Products | Focus | Duration |
|-------|----------|-------|----------|
| P0 | StealthRoute, CipherGate, Warden, Sentinel | Auth fixes | Week 1 |
| P1 | Argus, GhostOut, RedFlag | Production hardening | Week 2 |
| P2 | CodeHunter, ForgeBench, PasskeyVault | MVP completion | Week 3 |
| P3 | StealthRoute (relay), CipherGate (MPC), ThreatScan | Working prototypes | Week 4 |
| P4 | All products | Integration layer | Week 5 |
| P5 | All products | Community + open source | Week 6 |

---

## ✅ Success Criteria per Cycle

1. **All new code compiles** — `python3 -m py_compile` on every `.py` file
2. **All tests pass** — `pytest tests/ -v` clean
3. **No TODO/FIXME in core paths** — grep check before declaring done
4. **Auth enforced** — unauthenticated mutating requests return 401
5. **One feature closer to virtuous cycle** — data flows between products as designed

---

*Generated: 2026-05-05 | MITHRIL Security Cooperative*

# RedFlag — Real-Time Threat Exposure Monitor

## What is this?

Personal threat monitor for security-conscious individuals and autonomous AI agents. RedFlag watches your email, domain, and code in real-time — surfacing breaches, DNS exposures, spear-phishing, dark web hits, and code quality regressions before attackers exploit them.

## Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                        RedFlag API (FastAPI)                      │
│  /scan/* /breach/* /darkweb/* /monitor/* /alerts/* /triage/*    │
├──────────────┬───────────────┬────────────────┬─────────────────┤
│   Scanners   │  Agent Observer │  Webhook       │   Dashboard    │
│  - DNS/TLS    │  - Agent Registry│  Receiver     │   - Summary   │
│  - Breach     │  - ReviewEngine │  - GitHub push │   - Entries    │
│  - Dark Web   │  - CodeAnalyzer │  - Batch submit│   - History   │
│  - Phishing   │  - Comparator  │  - Generic     │   - Timeline   │
│  - HIBP       │  - ChromaStore │                │   - Risks      │
├──────────────┴───────────────┴────────────────┴─────────────────┤
│              Alert Pipeline (alerter + triage)                    │
│     Dedup → Suppression → Escalation → MITRE mapping            │
├─────────────────────────────────────────────────────────────────┤
│              SQLite (shared, single REDFLAG_DB)                  │
│  monitored_entries | scan_history | alerts | agents |          │
│  agent_commit_history | code_review_jobs | code_review_reports │
└─────────────────────────────────────────────────────────────────┘
```

## Alert Types

### Threat Monitor Alerts
| Type | Severity source |
|------|----------------|
| `breach_found` | Breach aggregator |
| `darkweb_hit` | Dark web scanner |
| `hibp_exposure` | HIBP scanner |
| `phishing_detected` | Spear-phishing detector |
| `dns_change` | DNS scanner |
| `new_subdomain` | Subdomain enumerator |
| `tls_expiring` | TLS scanner |
| `port_exposed` | Port scanner |
| `lookalike_domain` | Domain analyzer |
| `spear_phishing` | Email header analyzer |
| `score_threshold` | Generic threshold |

### Agent Observer Alerts
| Type | Trigger |
|------|---------|
| `agent_code_low_score` | Code review score below threshold |
| `agent_security_vulnerability` | Critical security issue detected |
| `agent_architecture_anti_pattern` | Architectural issue in agent code |
| `agent_new_pattern` | First-seen pattern from agent |
| `agent_dependency_risk` | Risky dependency detected |
| `agent_dormant` | Agent missed heartbeat >24h |
| `agent_suspected_compromised` | Agent secret hash mismatch |
| `agent_rate_limit_warning` | API rate limit approaching |
| `reference_db_stale` | Reference DB >7 days without update |
| `reference_db_low_coverage` | Language coverage <10 patterns |

## Code Review Dimensions

| Dimension | Weight | Description |
|-----------|--------|-------------|
| Security | 60% | SQLi, command injection, secrets, XSS, auth |
| Anti-patterns | 25% | Globals, bare except, busy-wait, TODO in code |
| Reference comparison | 15% | ChromaDB vector similarity vs open-source reference patterns |

## API Endpoints

```
Health:    GET  /health
Breach:    GET  /breach/{email}        — full multi-source breach scan
           GET  /breach/hibp/{email}  — HIBP only
           POST /breach/password-check — k-anonymity password check
Dark Web:  GET  /darkweb/{email}       — dark web monitoring
DNS:       GET  /scan/domain/{domain}  — DNS threat scan
           GET  /scan/tls/{domain}    — TLS cert check
           GET  /scan/email-security/{domain} — SPF/DMARC/DKIM
           GET  /scan/ports/{host}     — port scan (rate-limited)
Phishing:  POST /phishing/analyze      — email header analysis
Monitor:   POST /monitor/add          — add email/domain to monitoring
           DELETE /monitor/{email}     — remove from monitoring
           GET  /monitor/status        — monitoring status
           POST /monitor/scan          — trigger manual scan
Alerts:    GET  /alerts               — list active alerts
           POST /alerts               — create alert
           POST /alerts/{id}/resolve  — resolve alert
           POST /alerts/resolve-all   — resolve all alerts
Triage:    POST /triage               — route alert through MITRE triage
Dashboard: GET  /dashboard/summary    — threat summary

Agent Observer:
  POST /webhook/submit               — generic code submission
  POST /webhook/batch                — batch code submission
  POST /webhook/github/push          — GitHub push webhook

Agent Registry:
  GET  /agents                       — list registered agents
  GET  /agents/{id}                  — get agent profile
  POST /agents/register              — register new agent
  POST /agents/{id}/heartbeat        — heartbeat ping
  GET  /agents/{id}/history         — commit score history
  GET  /agents/{id}/trend           — score trend + regression
  GET  /agents/leaderboard           — agent rankings
  GET  /agents/dormant              — dormant agents
  GET  /ref-db/stats                 — reference DB statistics
  GET  /ref-db/search                — search reference patterns
```

## Deployment Modes

| Mode | Description |
|------|-------------|
| **Personal** | Single-user, local SQLite, no cloud dependency |
| **Team** | Shared SQLite on network drive, API keys for all members |
| **Agent-hosted** | Self-hosted by autonomous agents, Webhook receiver for code push |

## MITHRIL Design Checklist

1. **Sovereignty first** — All data in local SQLite, no mandatory cloud, self-hostable
2. **AI as amplifier** — ML anomaly scoring + rule-based triage augments human judgment
3. **Defense in depth** — Alert deduplication + suppression + escalation + MITRE mapping
4. **Open by default** — Reference DB seeded from permissively-licensed open-source code
5. **Self-hostable** — `pip install` + SQLite, runs on Raspberry Pi

## File Structure

```
RedFlag/
├── src/
│   ├── api/main.py              — FastAPI app (25 routes)
│   ├── api/auth.py             — API key management
│   ├── api/sso_client.py       — Mithril SSO JWT validation
│   ├── api/sso_routes.py       — SSO auth routes (7 endpoints)
│   ├── models/__init__.py      — Pydantic models + enums
│   ├── monitors/
│   │   ├── scheduler.py         — Background periodic scanning (APScheduler)
│   │   └── alerter.py          — Deduplication, suppression, escalation logic
│   ├── scanners/
│   │   ├── dns_scanner.py      — WHOIS, DNS records, TLS, SPF/DMARC, port scan
│   │   ├── breach_aggregator.py — HIBP, DeHashed, LeakCheck aggregation
│   │   ├── hibp_scanner.py      — HIBP k-anonymity breach + paste check
│   │   ├── darkweb_scanner.py   — Dark web monitoring (LeakCheck, PasteBin)
│   │   └── phishing_detector.py — Email header + body spear-phishing analysis
│   ├── alerts/
│   │   └── triage.py           — MITRE ATT&CK mapping + severity scoring
│   ├── codereview/
│   │   ├── analyzer.py         — Security/anti-pattern/architecture detection
│   │   ├── comparator.py       — Reference pattern comparison via ChromaDB
│   │   ├── review_engine.py    — Full review pipeline orchestration
│   │   └── reference_db/
│   │       ├── chroma_store.py  — Vector store (ChromaDB + sentence-transformers)
│   │       ├── indexer.py       — GitHub repo indexer
│   │       └── seed/           — Seeded reference patterns (Python, Go, Rust, TS)
│   ├── agent_registry/
│   │   └── agent_registry.py   — Agent profiles, heartbeats, regression detection
│   ├── observer/
│   │   ├── alert_types.py      — Agent alert type taxonomy + RedFlag mapping
│   │   └── __init__.py
│   ├── webhook_receiver/
│   │   └── webhook_receiver.py  — GitHub push, generic code, batch submission
│   ├── github_client/
│   │   ├── client.py           — Authenticated GitHub API client
│   │   └── indexer.py          — Repo tree download + language detection
│   └── dashboard/
│       └── routes.py           — Dashboard data endpoints
├── SPEC.md (this file)
└── README.md
```

## Build Phases

### Phase 1 — Core Threat Monitors
- [x] DNS + TLS + email security scanner
- [x] Breach aggregator (HIBP, DeHashed, LeakCheck)
- [x] HIBP k-anonymity integration
- [x] Dark web scanner (LeakCheck, PasteBin)
- [x] Spear-phishing detector (header analysis, lookalike domain)
- [x] Alert deduplication + suppression + escalation logic
- [x] MITRE ATT&CK triage mapping
- [x] SQLite schema (monitored_entries, scan_history, alerts)

### Phase 2 — Continuous Monitoring
- [x] Background scheduler (APScheduler, hourly sweep)
- [x] Monitor entry CRUD (add, remove, scan)
- [x] Dashboard data endpoints
- [x] FastAPI app (25 routes)
- [x] Rate limiting (slowapi)

### Phase 3 — Code Review Engine
- [x] Reference pattern database (ChromaDB + sentence-transformers)
- [x] Security issue detection (SQLi, command injection, secrets, XSS, auth, crypto)
- [x] Anti-pattern detection (globals, bare except, busy-wait, TODO)
- [x] Architecture smell detection (file size, function length, nesting depth)
- [x] Reference comparison (structural, style, security posture similarity)
- [x] Review engine orchestration (async background processing)
- [x] Regression detection (sliding window score delta)

### Phase 4 — Agent Observer
- [x] Agent registry (registration, heartbeat, dormant detection)
- [x] Agent secret token auth (SHA-256 + hmac.compare_digest)
- [x] Commit history recording for regression tracking
- [x] Agent leaderboard (avg score + trend per agent)
- [x] Webhook receiver (GitHub push, generic code, batch submission)
- [x] Alert types for agent monitoring
- [x] Alert type → RedFlag AlertType mapping

### Phase 5 — MITRE ATT&CK Integration
- [x] Alert type → technique mapping (ATT&CK v14)
- [x] Tactic descriptions per MITRE framework
- [x] Severity scoring by data type (SSN/credit card > passwords > email)
- [x] Recommended action per alert type

### Phase 6 — Integration + Polish (this phase)
- [x] All AlertTypes valid (3 missing types added: AGENT_RATE_LIMIT_WARNING, REFERENCE_DB_STALE, REFERENCE_DB_LOW_COVERAGE)
- [x] Alerts table schema matches alerter (findings, suppressed, escalated, occurrence_count columns added)
- [x] Alert deduplication working (same fingerprint → duplicate)
- [x] Regression detection functional (detect_regression → detected=True when score drops ≥ threshold)
- [x] CodeAnalyzer catches SQLi + hardcoded secrets → correct CWE IDs (CWE-89, CWE-798)
- [x] All modules import cleanly (13/13 modules)
- [x] API app starts with 25 routes
- [x] Smoke tests pass: alert creation, deduplication, regression, code analysis, webhook routes
- [x] **Input validation** — `validate_domain()` / `validate_host()` regex on all scan endpoints, blocks injection chars
- [x] **Request body size limit** — 64 KB max, returns HTTP 413 before parsing
- [x] **Security headers middleware** — HSTS, X-Frame-Options, CSP, X-Content-Type-Options on all responses
- [x] **GitHub Actions CI** — smoke-tests.yml with import/auth/alerter/triage/FastAPI-load checks on every PR
- [x] **pytest suite** — 59 tests, all passing

### Phase 7 — SSO Integration (Mithril Unified Identity)
- [x] **SSO Client** (`src/api/sso_client.py`) — validates Mithril SSO JWTs, maps to RedFlag API keys
- [x] **SSO Auth Routes** (`src/api/sso_routes.py`) — authorize, token exchange, token validate, products discovery
- [x] **Unified auth dependency** — `get_auth_user()` accepts both `X-API-Key` (RedFlag native) and `Authorization: Bearer <SSO JWT>` (Mithril SSO)
- [x] **Product registry discovery** — RedFlag can query `GET /auth/products` on the SSO provider
- [x] **7 new SSO routes** — `/auth/sso/providers`, `/auth/sso/status`, `/auth/sso/authorize`, `/auth/sso/token`, `/auth/sso/token/validate`, `/auth/sso/products`, `/auth/sso/me`
- [x] **Dual authentication on all routes** — API key auth for native users, SSO JWT auth for SSO users
- [x] **55 total routes** (was 25 before Phase 6 + SSO) — SSO adds 7 new endpoints, all routes tested

### Phase 8 — Client Tooling (VS Code + CLI + Reports)
- [x] **CLI tool** (`src/cli/__init__.py`) — full command suite: `scan`, `monitor`, `alerts`, `agents`, `report`, `config` subcommands. Installed via `redflag` entry point in pyproject.toml.
- [x] **HTML reports** (`src/reports/html_report.py`) — self-contained, dark-themed threat exposure reports. Uses real DB data for monitored entries, alerts, and scan history.
- [x] **PDF reports** (`src/reports/pdf_report.py`) — tries weasyprint → pdfkit → reportlab → HTML fallback. ReportLab path implemented for server environments without extra fonts.
- [x] **VS Code Extension** (`vscode-extension/`) — full TypeScript extension with: API key login/configure, tree view for alerts/agents/monitored entries, inline scan commands (breach + DNS), alert detail webview with resolve action, status bar showing alert counts, activity bar icon, dark theme, auto-scan on workspace open.

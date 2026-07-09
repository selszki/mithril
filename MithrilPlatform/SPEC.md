# Mithril Platform — Unified Security Platform

## What is this?

A federated platform shell that unifies all MITHRIL products under one auth layer, API gateway, and alert correlation engine. Each product remains independently deployable while sharing identity, billing, and cross-product intelligence.

## Architecture

```
┌────────────────────────────────────────────────────────────────┐
│                      Platform Shell (React)                    │
│         Product Hub | Unified Alert Feed | Settings           │
├────────────────────────────────────────────────────────────────┤
│                     Platform API Gateway                       │
│      gateway.py → routes to product services, auth, billing    │
├──────────┬──────────────┬─────────────────┬───────────────────┤
│ Product  │ Product      │ Shared Auth     │ Shared Services    │
│ Services │ APIs         │ (UnifiedIdentity│ (alert correlation│
│ (per-    │              │ SSO + MFA)     │  billing, analytics│
│ product  │              │                 │  ml prediction)   │
│ DB)      │              │                 │                   │
└──────────┴──────────────┴─────────────────┴───────────────────┘
```

## Deployment Modes

| Mode | Description |
|------|-------------|
| **Managed** | SaaS on `cloud.mithril.security` — multi-tenant, managed billing |
| **Self-Hosted** | Docker/K8s — single-tenant, full sovereignty |

## Shared Services

### API Gateway (`src/api/gateway/`)
- Routes requests to appropriate product services
- Auth middleware (validates JWT from UnifiedIdentity)
- Rate limiting per tier
- Request logging + tracing

### Alert Correlation Engine (`src/api/alerts/`)
- Aggregates alerts from all products
- Temporal clustering — deduplicates near-simultaneous alerts across products
- Causal chaining — links related alerts (e.g., breach → DNS spike → suspicious ASN)
- ML anomaly detection on alert chains
- Prediction engine: "Based on 30 similar incidents, this precedes phishing"

### Unified Billing (`src/api/billing/`)
- Per-product usage tracking → single invoice
- Tier management (free/plus/lifetime/family)
- Cooperative revenue split (open source contributors)
- Org-level spend limits + alerts

### Product Registry (upgraded from UnifiedIdentity)
- Extends existing `product_registry.py` with deployment_mode and cross_product_correlation
- Tracks which products share the analytics layer

### Update Channel (`src/api/updates/`)
- Self-hosted installs pull from MITHRIL update server
- Version pinning for air-gapped environments
- Integrity verification (Sigstore signing)

## Products

| Product | Tier | Alert Sources |
|---------|------|--------------|
| RedFlag | free | breach, DNS, spear-phishing, dark web |
| ThreatScan | free | file hash, AST, LLM verdict |
| Sentinel | free | SIEM events, correlation alerts |
| StealthRoute | free | tunnel status, connectivity |
| GhostOut | plus | broker found, removal completed |
| CodeHunter | plus | CVE findings, exploit released |
| Argus | plus | threat intel, attack surface |
| Warden | plus | automated response triggers |
| CipherGate | plus | MPC shard events |
| PasskeyVault | plus | auth events, breach alerts |
| IronGate | plus | gateway anomalies |

## Cross-Product Correlation

```
GhostOut broker found
    ↓
RedFlag DNS spike on same org
    ↓
Sentinel unusual login pattern
    ↓
Argus suspicious ASN traffic
    ↓
Correlated Incident: "targeting campaign in progress"
```

## Alert Types

### Correlation-Generated (new)
- `CORRELATED_INCIDENT` — cross-product incident detected
- `ANOMALY_PREDICTED` — ML predicts escalation based on alert pattern
- `REGRESSION_DETECTED` — product metric dropped vs baseline

## API Endpoints

```
GET  /health                          — Platform health
GET  /products                        — All products + access status
GET  /products/{id}                   — Product manifest + status
GET  /alerts                          — Unified alert feed
GET  /alerts/{id}                    — Alert detail (includes correlation chain)
POST /alerts/{id}/acknowledge        — Acknowledge alert
POST /alerts/{id}/escalate            — Escalate to next tier
GET  /alerts/correlated              — All correlated incidents
GET  /alerts/predictions             — ML predictions
GET  /billing/invoice                — Current invoice
GET  /billing/usage                  — Per-product usage breakdown
POST /billing/limit                  — Set org spend limit
GET  /updates/check                  — Check for updates (self-hosted)
POST /updates/apply                  — Apply update (self-hosted)
GET  /org                            — Org profile
GET  /org/members                    — Org members
```

## Self-Hosted CLI (`mithrilctl`)

```bash
mithrilctl deploy --all               # Deploy full stack
mithrilctl deploy --products=redflag,ghostout  # Specific products
mithrilctl status                     # Health check all services
mithrilctl logs --product=redflag     # Tail logs
mithrilctl update                     # Pull latest from update channel
mithrilctl update --pin=v1.2.3       # Pin version
mithrilctl backup                     # Backup all data
mithrilctl restore --latest          # Restore from backup
```

## MITHRIL Design Checklist

1. **Sovereignty first** — Self-hosted stays fully sovereign, no mandatory cloud dependency
2. **AI as amplifier** — ML augments human judgment, doesn't replace it (explainable predictions)
3. **Defense in depth** — Multiple correlation layers, alert deduplication, prediction confidence
4. **Open by default** — Platform code open source, detection rules shared
5. **Self-hostable** — `mithrilctl deploy --all` runs everything on a Raspberry Pi

## File Structure

```
MithrilPlatform/
├── src/
│   ├── api/
│   │   ├── gateway/          # FastAPI gateway
│   │   ├── alerts/           # Alert correlation engine
│   │   ├── billing/          # Unified billing
│   │   ├── registry/         # Product registry
│   │   └── updates/          # Update channel server
│   ├── shared/
│   │   ├── models/           # Shared Pydantic models
│   │   └── middleware/      # Auth, rate limit middleware
│   ├── auth/                 # SSO integration wrappers
│   └── ml/
│       └── predictor.py      # ML prediction engine (Phase 3)
├── ui/                       # React platform shell
├── deploy/
│   ├── docker/               # Docker compose
│   └── k8s/                  # Kubernetes manifests
├── cli/
│   ├── mithrilctl.py         # Self-hosted deploy CLI
│   └── update_channel.py     # Update channel management CLI
└── SPEC.md
```

## Build Phases

### Phase 1 — Platform API + Gateway
- [x] Project scaffold
- [x] Gateway routing to product services
- [x] Auth middleware (JWT from UnifiedIdentity)
- [x] Product registry (extend existing)
- [x] Basic alert aggregation endpoint

### Phase 2 — Alert Correlation Engine
- [x] Alert ingestion from all products
- [x] Temporal clustering (deduplication)
- [x] Causal chaining v1
- [x] Unified alert feed API
- [x] ML Prediction Engine (rule-based, ML-ready feature store)
- [x] Cross-product incident detection
- [x] Update Channel Server (version registry, Sigstore signing, air-gapped support)
- [x] mithrilctl update CLI (check/apply/pin/rollback/register)

### Phase 3 — Prediction Engine
- [x] ML feature store (sliding window baseline, anomaly scoring)
- [x] Rule-based predictions with confidence scores
- [x] Chain-based predictions (multi-source cross-product incidents)
- [x] sklearn model loading (`load_ml_model`, joblib-compatible)
- [x] sklearn model inference (`_predict_ml`, LogisticRegression predict_proba)
- [x] sklearn model training scaffold (`train_model`, produces .joblib + .meta.json)
- [x] Feature vectorizer (`_features_to_vector`, 21-dim, sklearn-compatible)
- [x] Invoice generation with per-product breakdown
- [x] Invoice lifecycle (draft → finalized → paid)
- [x] Invoice list + filter by status
- [x] Update channel integration (`/updates/check`, `/updates/apply`)
- [x] ML model management endpoints (`/ml/stats`, `/ml/model/load`, `/ml/model/train`)

### Phase 4 — Billing + Update Channel
- [x] Unified billing portal (BillingManager scaffolded)
- [x] Update channel server (version registry, Sigstore signing, air-gapped support)
- [x] Self-hosted update CLI (mithrilctl update)
- [ ] Invoice generation with per-product breakdown

### Phase 5 — Platform Shell (UI)
- [x] React dashboard scaffold
- [x] Product hub (product cards + status)
- [x] Unified alert feed
- [x] Predictions page (ML predictions + correlated incidents)
- [x] Org settings (plan, billing, updates)
- [x] Product dashboard (deep-link to individual product detail)
- [x] Real-time alert streaming (SSE) — `GET /alerts/stream`, `useAlertStream` hook, auto-reconnect, cache injection

### Phase 6 — Self-Hosted Deploy
- [x] Docker compose
- [x] Kubernetes manifests
- [x] mithrilctl CLI

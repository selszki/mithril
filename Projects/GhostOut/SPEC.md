# GhostOut — Privacy Erasure Platform

## What is this?

GhostOut discovers and removes personal data from data brokers. GDPR Article 17, CCPA, CPRA, BSI, and generic frameworks supported. Self-hostable: single `pip install` + SQLite, runs on a Raspberry Pi.

## Architecture

```
GhostOut API (FastAPI)
├── /scan           — broker discovery scan
├── /removal/*      — removal request generation
├── /monitor/*      — continuous monitoring
├── /brokers/*      — broker registry (16 brokers)
├── /dashboard/*     — summary stats
├── /alerts/*       — alert lifecycle
└── /auth/sso/*     — Mithril Unified Identity SSO (Phase 7)
```

## Key Features

| Feature | Status |
|---------|--------|
| 16-broker registry (people search, background check, marketing) | ✅ |
| GDPR/CCPA/CPRA/BSI/generic removal letter generation | ✅ |
| APScheduler background monitoring | ✅ |
| API key auth + Mithril SSO (dual) | ✅ |
| FastAPI + bcrypt key hashing | ✅ |
| Security headers middleware | ✅ |
| Prometheus metrics endpoint | ✅ |
| Comprehensive pytest suite (32 tests) | ✅ |
| CLI tool (`ghostout` command) | ✅ |
| HTML + PDF report generation | ✅ |
| SSO token exchange flow | ✅ |

## MITHRIL Design Checklist

1. **Sovereignty first** — All data in local SQLite, no mandatory cloud
2. **AI as amplifier** — Broker risk scoring and removal prioritization augments human decisions
3. **Defense in depth** — Input validation, bcrypt hashing, rate limiting, auth middleware
4. **Open by default** — AGPL-3.0, permissive broker registry
5. **Self-hostable** — `pip install ghostout` + SQLite, no external DB required

## File Structure

```
GhostOut/
├── SPEC.md
├── README.md
├── pyproject.toml
├── tsconfig.json
├── src/
│   ├── api/
│   │   ├── main.py          — FastAPI app (25+ routes)
│   │   ├── sso_client.py    — SSO JWT validation + token exchange
│   │   └── sso_routes.py    — SSO auth routes
│   ├── scanners/
│   │   ├── broker_registry.py    — 16 brokers, removal priority ordering
│   │   └── removal_generator.py  — GDPR/CCPA/CPRA/BSI/generic letter templates
│   ├── monitors/
│   │   └── scheduler.py        — APScheduler periodic sweep
│   ├── models/
│   │   └── __init__.py         — Pydantic enums + domain models
│   └── cli/
│       └── __init__.py         — Full CLI: scan, monitor, removal, alerts, report, config
└── tests/
    ├── conftest.py            — pytest fixtures (db, api_key)
    ├── test_core.py           — Original 30 tests
    └── test_suite.py          — New comprehensive tests (32 passing)
```

## Deployment Modes

| Mode | Description |
|------|-------------|
| **Personal** | Single-user, local SQLite, `ghostout` CLI, no cloud |
| **Team** | Shared SQLite on network drive, API keys for all members |
| **Self-hosted agent** | Background scheduler + CLI for automated sweeps |

## Running

```bash
# API server
pip install -e ".[dev]"
ghostout  # or: python -m api.main

# CLI
ghostout scan --email you@example.com
ghostout monitor add --email you@example.com
ghostout removal generate --campaign-id <id>
ghostout report --output privacy-report.html

# Tests
pytest tests/test_suite.py -v
```

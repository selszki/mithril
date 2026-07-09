# GhostOut — Privacy Erasure Tool

> Individual data sovereignty through automated erasure. Discover where your data exists across data brokers, people-search sites, and surveillance databases — then remove it.

## MITHRIL Design Checklist

| Question | Answer |
|----------|--------|
| Increase individual sovereignty? | Yes — users own their removal workflow, GhostOut is the tool not the gatekeeper |
| AI augment rather than replace? | Yes — generates legally-correct templates; human reviews and sends |
| Multiple layers of defense? | Yes — broker scan → removal request → follow-up → re-appearance monitoring |
| Could be open source? | Yes — removal templates and broker registry are already open |
| Failure mode? | Broker ignores request → escalate to regulatory body (FTC, DPC) |

---

## Quick Start

```bash
pip install -e .
ghostout                  # starts API on port 8030
```

Or run directly:

```bash
cd src && python -m api.main
```

## Architecture

```
Identity Input (name, email, phone)
    │
    ▼
Data Broker Scanner (15+ brokers)
    │
    ▼
Scan Campaign Results
    │
    ▼
Removal Request Generator (GDPR/CCPA/CPRA/BSI)
    │
    ▼
User Reviews & Sends (from their own email)
    │
    ▼
Re-appearance Monitor (periodic re-scan)
```

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Service health |
| GET | `/brokers` | List all known brokers |
| GET | `/brokers/{id}` | Broker details + removal URL |
| GET | `/brokers/categories` | Broker categories |
| POST | `/identity/hash` | Privacy-safe identity hash |
| POST | `/scan/start` | Start a broker scan campaign |
| GET | `/scan/{campaign_id}` | Get scan results |
| POST | `/scan/{campaign_id}/result` | Add broker scan result |
| POST | `/removal/generate` | Generate removal requests for found profiles |
| GET | `/removal/{request_id}` | Get removal request |
| POST | `/removal/{request_id}/submit` | Mark request as submitted |
| POST | `/removal/{request_id}/complete` | Mark as completed |
| GET | `/templates/{framework}/{broker_id}` | Get email template |

## Broker Registry

GhostOut maintains a registry of **15+ known data brokers** across categories:

- **People Search** — Whitepages, Spokeo, BeenVerified, TruthFinder, FastPeopleSearch, That's Them, Radaris, PeopleFinders
- **Background Checks** — Instant Checkmate, PublicChecks, CVSheets
- **Marketing** — Acxiom, Oracle Data
- **GDPR-covered** — LocateAd (EU)

Each broker entry includes:
- Removal URL and requirements
- Legal framework (GDPR, CCPA, generic)
- Verification method (email, postal, none)
- Scrape difficulty

## Removal Frameworks

| Framework | Jurisdiction | Basis |
|-----------|-------------|-------|
| GDPR | EU | Article 17 Right to Erasure |
| CCPA | California | Section 1798.100-199.100 |
| CPRA | California | Prop 24 — extends CCPA |
| BSI | Vermont | Data broker registration law |
| Generic | All US | Opt-out forms |

## Data Privacy

- **PII never stored in logs** — identity hashed before storage
- **Removal requests sent from user's email** — not GhostOut infrastructure — maximizes legal standing
- **No active scanning** — passive OSINT only (publicly accessible broker pages)
- **Request deduplication** — identity_hash prevents duplicate requests

## Running Tests

```bash
pip install -e ".[dev]"
pytest tests/ -v
```

## Next: Connecting to Existing Agents

The existing TypeScript agents (`src/agents/`) handle:
- `data-broker-scanner/` — scans broker sites for profiles
- `removal-automation/` — tracks request status, sends follow-ups
- `social-media/` — social media profile removal
- `government-records/` — public records discovery

These agents should call the Python API endpoints to store results and manage campaigns.

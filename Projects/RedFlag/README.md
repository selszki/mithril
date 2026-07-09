# RedFlag — Real-Time Threat Exposure Monitor

> Passive OSINT scanner for personal domain/email exposure. Tracks breaches, DNS health, spear-phishing, and dark web hits — so you know what an attacker knows about you.

## Features

- **Breach aggregation** — HIBP, DeHashed, LeakCheck (K-anonymity for passwords)
- **Dark web monitoring** — PasteBin, Selerity, breach databases
- **DNS health** — WHOIS, subdomains, TLS certs, SPF/DMARC, port exposure
- **Spear-phishing detection** — Lookalike domains, reply-to mismatches, urgency language
- **MITRE ATT&CK mapping** — Every alert tagged with tactic + technique
- **Alert deduplication** — Suppression windows prevent alert fatigue
- **Background scheduler** — Hourly re-scans of monitored entries

## Quick Start

```bash
# Clone
cd Projects/RedFlag/src

# Scan a domain
python -m scanners.dns_scanner google.com

# Full breach check
python -m scanners.breach_aggregator user@example.com

# Run API server
REDFLAG_DB=/tmp/redflag.db PORT=8020 python -m api.main
# → http://localhost:8020/docs
```

## API Endpoints

```
GET  /health                    Health check
GET  /scan/domain/{domain}      DNS threat scan
GET  /scan/tls/{domain}         TLS certificate check
GET  /breach/{email}            Full breach aggregation
POST /breach/password-check     K-anonymity password check
POST /phishing/analyze           Spear-phishing header analysis
GET  /darkweb/{email}           Dark web exposure scan
POST /monitor/add               Add email to monitoring schedule
GET  /alerts                    Get unresolved alerts
POST /alerts/{id}/resolve       Mark alert resolved
```

## Environment Variables

| Variable | Description |
|---|---|
| `HIBP_API_KEY` | HaveIBeenPwned API key |
| `DEHASHED_API_KEY` | DeHashed API key |
| `LEAKCHECK_API_KEY` | LeakCheck.io API key |
| `REDFLAG_DB` | SQLite DB path (default: `/tmp/redflag_monitor.db`) |
| `PORT` | API server port (default: `8020`) |
| `URLSCAN_API_KEY` | URLScan.io API key for historical DNS |

## MITHRIL Design Checklist

1. **Sovereignty first** — All data stays in your own SQLite DB. No external telemetry.
2. **AI as amplifier** — Alerts are triaged by MITRE framework; human decides action.
3. **Defense in depth** — Multiple independent breach sources; suppression layers.
4. **Open by default** — AGPL source; removal request templates open.
5. **Self-hostable** — Single `pyproject.toml`, no mandatory cloud deps.

## Architecture

```
src/
├── scanners/
│   ├── dns_scanner.py       WHOIS, subdomains, TLS, SPF/DMARC, port scan
│   ├── breach_aggregator   HIBP + DeHashed + LeakCheck aggregation
│   ├── hibp_scanner.py      HIBP-only with K-anonymity password check
│   ├── darkweb_scanner.py   PasteBin/Selerity monitoring
│   └── phishing_detector.py Lookalike domain + header analysis
├── monitor/
│   ├── scheduler.py        Background hourly re-scan scheduler
│   └── alerter.py           Deduplication + escalation suppression
├── alerts/
│   └── triage.py           MITRE ATT&CK mapping + severity scoring
├── dashboard/
│   └── routes.py           FastAPI dashboard endpoints
├── models/
│   └── __init__.py        Pydantic models + enums
└── api/
    └── main.py             FastAPI entry point
```

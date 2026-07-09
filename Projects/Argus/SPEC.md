# Argus Security Intelligence Platform — Product Specification

> Parent platform for all Mithril security products. Threat monitoring, CVE feeds, alerting, and attack surface visibility.

## 1. Vision & Purpose

Argus is the central nervous system of the Mithril Security Cooperative's product suite — a real-time security intelligence platform that aggregates vulnerability data from multiple upstream sources (NVD, GHSA, OSV, CISA KEV, EPSS), enriches findings with AI-powered context via LiteLLM, and delivers actionable alerts through Telegram and email.

**Core question Argus answers:** "What vulnerabilities am I exposed to right now, which ones matter most, and what should I do about them?"

**MITHRIL Design Checklist:**
1. ✅ Increases individual sovereignty — organizations own their finding data, alert history, and enrichment cache in their own MySQL instance
2. ✅ AI augments human judgment — enrichment surfaces context but humans decide response
3. ✅ Defense in depth — layered feeds + AI enrichment + multi-channel alerts
4. ✅ Open source (AGPL) — source will be available; commercial license for those who want to embed without copyleft
5. ✅ Failure mode is bounded — if LiteLLM is down, enrichment is skipped (findings still flow); if MySQL is down, API returns 503 (graceful degradation)

## 2. What It Is Not

- A SIEM (no log aggregation, no search analytics)
- A penetration testing tool
- A vulnerability scanner
- A patch management system

## 3. Architecture

```
┌──────────────────────────────────────────────────────────────────┐
│                        UPSTREAM FEEDS                             │
│  NVD │ GHSA │ OSV │ CISA KEV │ EPSS                              │
└────────────┬───────────────┬──────────────┬──────────────────────┘
             │               │              │
         n8n pipelines (ingest automation)                         │
             │                                                       │
             ▼                                                       │
┌──────────────────────────────────────────────────────────────────┐
│                      MySQL (findings DB)                          │
│  findings │ alerts │ alert_dedup                                 │
└──────────────────────────┬───────────────────────────────────────┘
                           │
                           ▼
┌──────────────────────────────────────────────────────────────────┐
│                      Argus API (FastAPI)                          │
│  GET /health │ GET /findings │ GET /findings/{cve_id}             │
│  POST /findings/ingest │ GET /alerts │ POST /alerts/test          │
└──────────────────────────┬───────────────────────────────────────┘
                           │
             ┌─────────────┴──────────────┐
             ▼                            ▼
┌──────────────────────┐      ┌───────────────────────┐
│   LiteLLM Proxy       │      │    RAG (Qdrant)        │
│   claude-primary      │      │   (future)            │
│   (enrichment)        │      └───────────────────────┘
└──────────────────────┘
             │
             ▼
┌──────────────────────────────────────────────────────────────────┐
│                    ALERT DELIVERY                                 │
│  Telegram (existing bot) │ Email (SMTP)                           │
└──────────────────────────────────────────────────────────────────┘
             │
             ▼
┌──────────────────────────────────────────────────────────────────┐
│                  CodeHunter VS Code Extension                      │
│              (consumer — views enriched findings)                 │
└──────────────────────────────────────────────────────────────────┘
```

## 4. Data Models

### Finding
| Field | Type | Description |
|-------|------|-------------|
| `id` | `VARCHAR(36)` | UUID primary key |
| `cve_id` | `VARCHAR(20)` | CVE identifier (e.g. CVE-2024-12345), unique |
| `title` | `VARCHAR(500)` | Short title |
| `severity` | `ENUM` | CRITICAL, HIGH, MEDIUM, LOW, INFO |
| `cvss_score` | `DECIMAL(3,1)` | 0.0–10.0 |
| `cvss_vector` | `VARCHAR(200)` | CVSS vector string |
| `cwe_id` | `VARCHAR(20)` | CWE identifier |
| `description` | `TEXT` | Full description |
| `source` | `ENUM` | NVD, GHSA, OSV, CISA_KEV, COMMUNITY |
| `references` | `JSON` | List of reference URLs |
| `tags` | `JSON` | List of tags (affected products, etc.) |
| `created_at` | `TIMESTAMP` | When ingested |
| `enriched_at` | `TIMESTAMP` | When enrichment ran (null = pending) |

### Alert
| Field | Type | Description |
|-------|------|-------------|
| `id` | `VARCHAR(36)` | UUID primary key |
| `finding_id` | `VARCHAR(36)` | FK to findings |
| `channel` | `ENUM` | telegram, email |
| `status` | `ENUM` | sent, failed, pending |
| `error` | `TEXT` | Error message if failed |
| `sent_at` | `TIMESTAMP` | When sent |
| `created_at` | `TIMESTAMP` | When alert record created |

### AlertDedup
| Field | Type | Description |
|-------|------|-------------|
| `cve_id` | `VARCHAR(20)` | PK — the CVE being dedup'd |
| `severity` | `ENUM` | Severity at time of last alert |
| `last_alerted_at` | `TIMESTAMP` | Last alert time |

## 5. API Endpoints

### `GET /health`
Returns service health status.
- **Response:** `{"status": "healthy", "timestamp": "..."}`

### `GET /findings`
List findings with optional filters.
- **Query params:** `severity`, `source`, `cvss_min`, `date_from`, `date_to`, `limit`, `offset`
- **Response:** `{"findings": [...], "total": N, "limit": N, "offset": N}`

### `GET /findings/{cve_id}`
Single finding detail. If `enriched_at` is null, triggers async enrichment.
- **Response:** `Finding` object with enrichment fields populated if available

### `POST /findings/ingest`
Internal endpoint for n8n pipelines to push findings in bulk.
- **Body:** `IngestPayload` (list of findings)
- **Response:** `{"ingested": N, "skipped": N, "errors": [...]}`

### `GET /alerts`
Alert history.
- **Query params:** `status`, `channel`, `finding_id`, `limit`, `offset`
- **Response:** `{"alerts": [...], "total": N}`

### `POST /alerts/test`
Send a test alert to Telegram (uses existing bot token).
- **Body:** `{"channel": "telegram", "test_message": "..."}`
- **Response:** `{"status": "sent", "alert_id": "..."}`

## 6. Feed Connectors

### NVD (nvd.py)
- Uses NVD CVE API v2 (`https://services.nvd.nist.gov/rest/json/cves/2.0`)
- Fetch by `pubStartDate` / `pubEndDate` or `lastModStartDate` / `lastModEndDate`
- Rate limit: 1 request per 6 seconds (NVD requirement)
- Maps to internal `Finding` model

### GHSA (ghsa.py)
- Uses GitHub GraphQL API (`https://api.github.com/graphql`)
- Queries `securityAdvisories` with `publishedAfter` filter
- Requires `GITHUB_TOKEN` env var (existing token OK)

### OSV (osv.py)
- Uses OSV.dev REST API (`https://api.osv.dev/v1/query`)
- Supports package-specific queries and CVE lookups
- Free, no auth required

### CISA KEV (cisa_kev.py)
- Downloads CISA KEV JSON from `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`
- Weekly cadence (CISA updates weekly)
- No auth required

### EPSS (epss.py)
- Uses FIRST.org EPSS API (`https://api.first.org/v1/epss`)
- Provides probability-of-exploitation scoring
- Free, no auth required

## 7. Alert Routing (alerter.py)

### Deduplication
- Before sending, check `alert_dedup` table
- If `cve_id` exists and was alerted within 24h AND severity hasn't increased → skip
- If severity HAS increased since last alert → allow re-alert

### Rate Limiting
- Per severity tier: max **10 alerts per hour**
- Uses in-memory sliding window + MySQL persistence
- Counts are per (severity tier, channel) combination

### Channels
- **Telegram:** Existing bot token from env `TELEGRAM_BOT_TOKEN`, chat ID from `TELEGRAM_CHAT_ID`
- **Email:** SMTP via env `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `ALERT_EMAIL_FROM`, `ALERT_EMAIL_TO`

## 8. Enrichment (enricher.py)

Calls `claude-primary` via LiteLLM proxy (`LITELLM_BASE_URL` env var) with a structured prompt:

```
You are a security intelligence analyst. Given the following CVE finding:

CVE: {cve_id}
Title: {title}
CVSS: {cvss_score} ({severity})
Description: {description}

Provide the following fields ONLY (JSON):
- expanded_description: 2-3 sentence plain-language explanation
- affected_products: list of known affected product patterns
- detection_rules: Sigma-formatted detection rule
- remediation: specific steps to remediate
```

Cached in MySQL by updating `enriched_at`. If enrichment fails, `enriched_at` stays null and the finding is re-tried on next fetch (up to 3 attempts, tracked via a retry count in `tags`).

## 9. MITHRIL Checklist Compliance

| Check | Status | Notes |
|-------|--------|-------|
| Individual sovereignty | ✅ | Finding data owned by org's MySQL; no data leaves without explicit alert |
| AI augment human judgment | ✅ | Enrichment is advisory; humans make remediation decisions |
| Defense in depth | ✅ | 5 upstream feeds → enrichment → 2 alert channels |
| Open by default | ✅ | AGPL license; commercial option for embedding |
| Self-hostable | ✅ | All components run on existing Hetzner VPS via Docker/Coolify |
| Failure mode bounded | ✅ | LiteLLM failure skips enrichment; MySQL failure returns 503; feeds can be disabled individually |

## 10. Technology Stack

- **Runtime:** Python 3.11+
- **API:** FastAPI + Pydantic v2
- **Database:** MySQL 8 (DigitalOcean, existing)
- **AI Enrichment:** LiteLLM proxy → claude-primary
- **Alert Bot:** Telegram (existing token)
- **Automation:** n8n (existing, for feed ingestion pipelines)
- **Type hints:** Required throughout

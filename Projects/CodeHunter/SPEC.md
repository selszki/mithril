# CodeHunter — Product Specification

> Derived from the CodeHunter Technical Brief for Zo (Mithril, April 2026 CONFIDENTIAL)

## 1. What It Is / What It Isn't

**CodeHunter IS:**
- An intelligence layer that sits in the IDE while the researcher reads code
- A RAG-powered "has this been found before?" engine over public vulnerability disclosures
- A scope-aware pattern highlighter that flags dangerous code patterns relevant to the active bug bounty program
- An AI-assisted report generator (structured, CVSS-scored)
- A community intel DB where researchers opt in to contribute anonymized findings

**CodeHunter is NOT:**
- A pentesting platform — no active scans against live targets
- A DAST tool — no traffic proxying, no active exploitation
- An autonomous agent — all AI outputs are suggestions, researcher decides
- A replacement for Burp Suite — augments, not replaces

## 2. System Architecture

### Components
- **VS Code Extension** — Sidebar + inline decorations (TypeScript)
- **FastAPI Backend** — Scanner pipeline + RAG lookup + report generation (Python 3.11+)
- **Qdrant** — Hybrid RAG vector DB (BGE-M3 embeddings)
- **MySQL** — User auth (api keys), community intel, trust scores
- **n8n pipelines** — Data ingestion from NVD, GHSA, OSV, CISA KEV, Nuclei, EPSS
- **LiteLLM** — Claude Sonnet for AI-assisted report generation and trust scoring
- **MCP Server** (FastMCP) — SSE transport, for AI agent layer (not VS Code extension)

### Data Sources (n8n → Qdrant)
- NVD / CVE
- GHSA (GitHub Security Advisory)
- OSV (Open Source Vulnerabilities)
- CISA KEV (Known Exploited Vulnerabilities)
- Nuclei Templates
- EPSS (Exploit Prediction Scoring System)

## 3. Canonical Finding Schema

```json
{
  "id": "uuid",
  "cve_id": "CVE-YYYY-XXXXX | null",
  "title": "string",
  "severity": "CRITICAL | HIGH | MEDIUM | LOW | INFO",
  "cvss_score": 0.0,
  "cvss_vector": "CVSS:3.1/...",
  "cwe_id": "CWE-XXX",
  "cwe_name": "string",
  "language": "python | javascript | go | ... | null",
  "framework": "django | express | gin | ... | null",
  "description": "string",
  "detection_pattern": "string (snippet)",
  "file_path_pattern": "regex | null",
  "matched_scanner": "semgrep | bandit | trivy | gitleaks | ...",
  "confidence": "HIGH | MEDIUM | LOW",
  "is_public": true,
  "source": "NVD | GHSA | community",
  "references": ["url"],
  "remediation": "string",
  "community_contrib_id": "uuid | null",
  "trust_score": 0.0,
  "created_at": "ISO8601",
  "updated_at": "ISO9601"
}
```

## 4. Scanner Normalization Map

| Scanner | Key Fields |
|---------|-----------|
| Semgrep | `results[].check_id`, `results[].path`, `results[].extra.message` |
| Bandit | `results[].issue_text`, `results[].filename`, `results[].issue_severity` |
| Trivy | `Results[].Target`, `Results[].Class`, `Results[].Title` |
| Gitleaks | `Results[].File`, `Results[].Secret`, `Results[].Rule` |

## 5. Qdrant Hybrid RAG

- **Embedding model:** BGE-M3 (multilingual, dense + sparse)
- **Search:** hybrid (dense vector × 0.6 + BM25 sparse × 0.4)
- **Collection config:** `codehunter_findings` with payload index on `cwe_id`, `language`, `severity`
- **Chunking:**
  - CVE/GHSA: whole record (never split)
  - CWE: paragraph-level with parent context
  - Nuclei: single chunk (id + name + tags + description)
  - Community findings: single chunk (title + message + snippet)
  - Writeups/blogs: late chunking (full doc → per-paragraph)

## 6. Backend API

**Stack:** FastAPI (Python 3.11+), Docker on Hetzner via Coolify, Redis, MySQL

| Endpoint | Method | Auth | Description |
|----------|--------|------|-------------|
| `/health` | GET | — | Health check |
| `/analyze` | POST | Bearer | Scanner pipeline + RAG lookup |
| `/rag/query` | POST | Bearer | Direct RAG query |
| `/report/generate` | POST | Bearer | Generate structured bug bounty report |
| `/community/contribute` | POST | Bearer | Anonymized finding contribution |
| `/auth/api-key` | POST | — | Issue API key (future) |

**Rate limits:** 100 req/hr free tier, 1000/hr paid
**Caching:** Redis — embedding cache (content hash → vector), result cache (query hash → results, 1hr TTL)

## 7. VS Code Extension UX

- **On file open/save:** debounce 800ms → `/analyze` → inline yellow squiggle decorations
- **Hover card:** title + severity + "similar findings" count
- **Findings sidebar:** tree grouped by severity
- **Research sidebar:** freetext → `/rag/query` → results with source links
- **Scope sidebar:** paste scope text → LLM parses → `in_scope[]` / `out_of_scope[]` → VS Code workspace settings (not server-synced)
- **Command palette:**
  - `CodeHunter: Generate Report` → report panel pre-filled
  - `CodeHunter: Contribute Finding` → consent dialog → `/community/contribute`

## 8. Community Intel DB

### Trust Scoring Pipeline
1. New contributor → findings held until 3 verified
2. Auto cross-ref NVD/GHSA: CWE + language + framework match → trust score ↑
3. LLM plausibility check (Claude) → flags implausible claims
4. Trust score ≥ 0.6 → embed into shared Qdrant collection
5. Anomaly detection → flag if findings diverge from community corpus

### MySQL Schema (key tables)
- `users` — api_key, tier, created_at
- `community_findings` — anonymized finding submissions
- `trust_scores` — per user, updated by pipeline
- `review_queue` — pending community findings

## 9. MCP Server Tools (AI agent layer)

- `cve_lookup(cve_id)` — Get CVE details
- `cwe_explore(cwe_id)` — Get CWE details + related CVEs
- `nuclei_scan(target, template_tags)` — Run nuclei scan
- `community_query(query)` — Query community findings
- `report_generate(finding)` → structured report

## 10. Build Phases

| Phase | Duration | Key Deliverables |
|-------|----------|-----------------|
| Phase 1 | Weeks 1–3 | Schema + MySQL migrations, 4 scanner adapters, Qdrant setup, backend API skeleton |
| Phase 2 | Weeks 4–6 | VS Code extension MVP, RAG query, scope manager, auth, Docker deploy |
| Phase 3 | Weeks 7–9 | Remaining adapters, report generator, community DB, trust scoring, MCP |
| Phase 4 | Weeks 10–12 | AGPL licensing, marketplace submit, docs, beta |

## 11. Existing Infrastructure (Do Not Rebuild)

- LiteLLM: `claude-primary` (Claude Sonnet), `qwen-primary`
- n8n: `automation.elevatedautomationco.com`
- MySQL: DigitalOcean (Mithril adds tables only)
- Supabase: fallback secrets store
- Telegram bot: reuse for alerts
- MacScan API: port 8765 (do not conflict)

## 12. Required Environment Variables

```
DATABASE_URL=...
QDRANT_URL=...
QDRANT_API_KEY=...
REDIS_URL=...
LITELLM_API_BASE=...
LITELLM_API_KEY=...
TELEGRAM_BOT_TOKEN=...
MACSCAN_API_URL=http://localhost:8765
```

## Phase 1 — Enhancement: Code-Similarity RAG ✅ (Completed Session 3)

### 1.1 — Code Chunker ✅
Code-aware chunking at function/method boundaries — never mid-function. AST-based for Python, regex boundary detection for JS/TS, heuristic fallback for other languages. Handles code snippets from CVE descriptions, community findings, and scanner results.
---

## 13. Auto-Semgrep Rule Generation (Improvement 2)

### Overview
Community findings + CVE descriptions automatically generate Semgrep YAML rules that are fed back into the scanner pipeline, creating a **feedback loop**: every verified finding makes the scanner smarter.

### Files
| File | Purpose |
|------|---------|
| `src/scanners/semgrep_rule_gen.py` | Core rule generation from Finding objects + CVE records |
| `src/scanners/auto_rule_gen.py` | CLI with watch mode, MySQL community lookup, index generation |

### How It Works
1. Verified community findings loaded from MySQL (or JSON file)
2. Each → `generate_from_finding()` → SemgrepRule dataclass
3. Pattern built from CWE templates + snippet generalization (vars → `$VAR`)
4. Validated (required fields, rule ID format, ReDoS check)
5. Written to `data/semgrep_rules/{rule_id}.yaml`
6. `_index.json` tracks all rules by CWE and language
7. Watch mode re-runs every 30 minutes

### CWE Pattern Templates
SQL injection (CWE-89), XSS (CWE-79), hardcoded secrets (CWE-798), command injection, SSRF, path traversal — with snippet-based fallback generalization.

### Running
```bash
python3 src/scanners/semgrep_rule_gen.py                    # demo
python3 src/scanners/auto_rule_gen.py --cve-list data/cves.json
python3 src/scanners/auto_rule_gen.py --watch              # every 30 min
```

### Output
```
data/semgrep_rules/
├── ch-89-python.yaml        # CWE-89, Python, ERROR
├── ch-79-python.yaml        # CWE-79, Python, WARNING
├── ch-798-javascript.yaml   # CWE-798, JavaScript, WARNING
└── _index.json              # full rule inventory
```

---

## 14. Code-Similarity RAG (Improvement 1)

### Overview
Enhances the text-only RAG with **code embedding** — researcher code chunks embedded alongside vulnerability descriptions, so "has this been found before?" searches find structurally similar vulnerable code.

### Files
| File | Purpose |
|------|---------|
| `src/rag/code_chunker.py` | AST-aware chunking (Python AST, JS regex, generic fallback) |
| `src/rag/embeddings.py` | Dual embedding: BGE-M3 (text) + UniXcoder/code-similarity (code) |
| `src/rag/hybrid_search.py` | Reciprocal Rank Fusion over text + code Qdrant collections |
| `src/rag/cve_code_extractor.py` | Fetches vulnerable+patched code from GHSA/NVD/OSV GitHub commits |
| `src/rag/code_rag.py` | Qdrant collection setup, chunk ingestion, similarity search CLI |

### Architecture
```
Researcher pastes code
        ↓
  code_chunker.py        ← chunks at function boundaries (AST/regex)
        ↓
  embeddings.py          ← dual embed: text (BGE-M3) + code (UniXcoder/fallback)
        ↓
  Qdrant × 2 collections: codehunter_vulns (text) + codehunter_code (code)
        ↓
  hybrid_search.py       ← Reciprocal Rank Fusion (RRF k=60)
        ↓
  Top-k results returned with source metadata + CVE/GHSA links
```

### Chunking Strategy
- **Python**: `ast.parse()` + function/class visitor
- **JavaScript/TypeScript**: regex for `function`, `const =`, `export`
- **Generic**: line-based with max 450 tokens, 50-token overlap

### Embedding Backends
1. BGE-M3 via local API (`http://localhost:8080`) — multilingual, sparse
2. OpenAI `text-embedding-3-small` via API key
3. Hash-based pseudo-embedding (no external dependency) → `n^2` cosine similarity

### CVE Code Extraction
`cve_code_extractor.py` uses GitHub API with token auth to:
- Find GHSA → commits with vulnerable + patched versions
- For NVD/OSV: scrape references for GitHub links
- Extract added/removed lines from diff
- Store as `code_chunk` payload with `commit_sha`, `repo`, `lang`


---

## 14. Backend v0.2 — Production Improvements

### Auth + Rate Limiting (`backend/auth.py`)
- Bearer token auth via `Authorization: Bearer <api_key>` header
- Token lookup in MySQL `users` table (no JWT needed for MVP)
- Sliding-window rate limit per tier: **100 req/hr** (free), **1000 req/hr** (paid)
- Redis-backed window counter (ZSET per user, 1hr TTL)
- Graceful degradation: if Redis is down, permissive (don't block users)
- `optional_user()` for unauthenticated community contributions

### Request/Response Models (`backend/models.py`)
- Pydantic v2 models with `Field()` descriptions for docs
- `AnalyzeRequest/Response`, `RagQueryRequest/Response`, `ReportRequest/Response`, `ContributeRequest/Response`
- `HealthResponse` with per-service status + rate limit remaining

### Backend Routes (`backend/main.py`)
- `GET /health` → MySQL, Redis, Qdrant status + tier-aware rate limit info
- `POST /analyze` → dedup + scope enforcement + CVSS auto-calculation + MySQL persistence
- `POST /rag/query` → hybrid RAG with language/severity filtering
- `POST /report/generate` → LiteLLM/Claude markdown reports + HTML conversion
- `POST /community/contribute` → trust scoring + review queue

### CVSS Integration
- Auto-calculates from `cvss_vector` if not provided
- Falls back to `SEVERITY_CVSS` lookup by severity label

---

## 15. Deployment Automation

### Files
- `DEPLOY.md` — Step-by-step production guide (env vars, MySQL, Qdrant, Docker, n8n, VS Code, MCP, smoke tests)
- `Dockerfile` — Full build with scanner tools + Python deps
- `docker-compose.yml` — MySQL, Redis, Qdrant, API, MCP, ingest-hook
- `.env.example` — All required environment variables documented

### One-line deploy
```bash
cp .env.example .env  # fill in credentials
docker compose up -d  # everything runs
```

---

## 15. EPSS Integration (Improvement 7)

EPSS (Exploit Prediction Scoring System) from [FIRST.org](https://www.first.org/epss/) provides the real-world probability that a CVE is actively exploited in the wild — complementing CVSS severity scores with active exploitation likelihood.

### How it works
- On every `/analyze` call, each finding with a `cve_id` is enriched with EPSS data via `enrich_finding()`
- EPSS scores are cached in-memory (1hr TTL) + Redis if available
- Batch API calls to FIRST.org: up to 100 CVEs per request
- `CISA_KEV` (Known Exploited Vulnerabilities catalog) cross-reference: if a CVE is in CISA KEV → `is_exploited=True`
- Combined **risk_score** = `sqrt((CVSS/10) × EPSS)` — geometric mean of severity + exploit likelihood

### EPSS fields added to findings
| Field | Type | Description |
|-------|------|-------------|
| `epss_score` | float (0-1) | Probability of exploitation in next 30 days |
| `epss_percentile` | float (0-1) | What % of CVEs score below this one |
| `epss_severity_class` | str | NEGLIGIBLE \| LOW \| MEDIUM \| HIGH \| CRITICAL |
| `is_exploited` | bool | True if in CISA KEV |
| `risk_score` | float (0-1) | Combined CVSS × EPSS geometric mean |

### Example enriched finding
```json
{
  "cve_id": "CVE-2024-1234",
  "severity": "HIGH",
  "cvss_score": 8.1,
  "epss_score": 0.45,
  "epss_percentile": 0.89,
  "epss_severity_class": "MEDIUM",
  "is_exploited": true,
  "risk_score": 0.605
}
```

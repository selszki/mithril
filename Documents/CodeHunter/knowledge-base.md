# CodeHunter Production Knowledge Base

## Product Identity

**Name:** CodeHunter
**Parent:** Argus Security Intelligence Platform (Mithril Security Cooperative)
**Type:** VS Code extension + RAG-powered backend
**License:** AGPL (open) / Commercial (dual-license)

**What it is:** An intelligence layer that sits in the IDE while the researcher reads code or reviews API responses. A RAG-powered 'has this been found before?' engine over public vulnerability disclosures, CVEs, and community findings.

**What it is NOT:**
- Pentesting platform (no active scans against live targets)
- DAST tool (no traffic proxying, no active exploitation)
- Autonomous agent (all AI outputs are suggestions, researcher decides)
- Replacement for Burp Suite (augments existing tooling)

---

## Architecture Overview

```
Researcher's VS Code
        ↓
VS Code Extension (debounce 800ms on file open/save)
        ↓
Backend API (FastAPI on Hetzner VPS via Coolify)
        ├── Scanner Pipeline (Semgrep, Bandit, Trivy, Gitleaks, Gosec, Grype, TruffleHog, Nuclei)
        ├── RAG Engine (Qdrant + BGE-M3 embeddings)
        └── Community Intel DB (MySQL + trust scoring)
        ↓
LiteLLM (claude-primary: Claude Sonnet, qwen-primary: Qwen)
        ↓
MCP Servers (FastMCP, SSE transport) — for AI agent tool use
```

---

## Data Feeds (Ingestion via n8n)

| Source | Format | Content |
|--------|--------|---------|
| NVD / CVE | JSON | Vulnerability records |
| GHSA (GitHub Security Advisory) | JSON | GitHub-originated advisories |
| OSV (Open Source Vulnerabilities) | JSON | Open source vulnerability DB |
| CISA KEV | JSON | Known Exploited Vulnerabilities catalog |
| Nuclei Templates | YAML | Detection templates |
| EPSS | JSON | Exploit Prediction Scoring |

---

## Canonical Finding Schema

Every scanner output normalizes to this schema:

```
finding_id: UUID
cwe_id: str (e.g. "CWE-79")
cvss_version: "3.1" | "3.0" | "2.0"
cvss_vector: str
cvss_score: float
severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "NONE"
title: str
description: str
snippet: str (relevant code snippet)
file_path: str
line_range: {start: int, end: int}
scanner_source: str
matched_tags: [str]
verified: bool
created_at: datetime
contributor_id: UUID | null
trust_score: float (0.0 - 1.0)
```

---

## Scanner Normalization Map

| Scanner | Output Format | Key Mappings |
|---------|--------------|--------------|
| Semgrep | JSON | path → file_path, extra.lines → snippet, check_id → cwe_id |
| Bandit | JSON | results.fix > fix, results.test_id → cwe_id |
| Trivy | JSON | Results[].file_path, Results[].Severity → severity |
| Gitleaks | JSON | file, line, rule → cwe_id |
| Gosec | JSON | issues[i].file → file_path, issues[i].rule → cwe_id |
| Grype | JSON | matches[].artifact → file_path, vuln.id → cve_id |
| TruffleHog | JSON | json.line → line, json.rule → rule |
| Nuclei | JSON | info.id → template_id, matched-at → file_path |

---

## RAG Architecture

**Vector DB:** Qdrant (hybrid search)
**Embedding model:** BGE-M3 (BAAI)
**Collection config:**
- dense vector: 1024 dim (BGE-M3)
- sparse vector: for keyword boost
- payload: full Finding object

**Chunking rules:**
- CVE/GHSA descriptions: embed whole record, never split
- CWE extended descriptions: paragraph-level chunks with parent document context
- Nuclei template metadata: embed info block (id + name + tags + description) as single chunk
- Community findings: embed title + message + snippet as single chunk
- Vulnerability writeups/blogs: late chunking (embed full doc first, then per-paragraph embeddings)

**Hybrid search query pattern:** combines dense (semantic) + sparse (BM25) + score fusion (RRF)

---

## Backend API Endpoints

| Method | Path | Purpose | Rate Limit |
|--------|------|---------|------------|
| POST | `/analyze` | Submit code for scanner + RAG lookup | 100/hr free / 1000/hr paid |
| POST | `/rag/query` | Direct RAG query without scanners | — |
| POST | `/report/generate` | Generate structured bug bounty report | — |
| POST | `/community/contribute` | Opt-in anonymized finding contribution | — |
| GET | `/health` | Health check | — |

**Auth:** Bearer token (API key per user, stored in MySQL)
**Caching:** Redis for embedding cache (content hash → vector, 1hr TTL)

---

## VS Code Extension Core UX

1. **On file open/save:** debounce 800ms → call `/analyze` → render inline decorations
2. **Inline decoration:** yellow squiggle on flagged line, hover card shows title + severity + similar findings count
3. **Sidebar — Findings:** tree of all findings in current file, grouped by severity
4. **Sidebar — Research:** freetext query box → `/rag/query` → render results with source links
5. **Sidebar — Scope:** paste program scope text → LLM parses into `{in_scope[], out_of_scope[]}` → stored per workspace (NOT synced to server)
6. **Command palette:**
   - `CodeHunter: Generate Report` → opens report panel pre-filled from current finding
   - `CodeHunter: Contribute Finding` → opt-in consent dialog → `/community/contribute`

**Scope enforcement:** out-of-scope patterns suppress findings; scope stored in VS Code workspace settings only.

---

## Community Intel DB

**MySQL schema** tracks: contributors, findings, trust scores
**Trust scoring pipeline:**
1. New contributor → findings held in review until 3 verified
2. Auto cross-reference against NVD/GHSA (CWE+language+framework match → trust +)
3. LLM plausibility check (Claude screens for internal consistency)
4. Minimum trust score: 0.6 before embedding into shared Qdrant
5. Poisoning defense: anomaly detection → auto-flag for human review if findings diverge from community corpus

---

## Build Phases

### Phase 1 — Foundation (weeks 1–3)
- [ ] Canonical Finding schema + MySQL migrations
- [ ] Scanner normalization: Semgrep, Bandit, Trivy, Gitleaks (4 adapters, 80% coverage)
- [ ] Qdrant collection + BGE-M3 embedding pipeline
- [ ] n8n → Qdrant ingestion hook (Zo connects to existing n8n)
- [ ] Backend API skeleton: `/health`, `/analyze` (scanners only), `/rag/query`

### Phase 2 — VS Code MVP (weeks 4–6)
- [ ] VS Code extension: file analysis on save, inline decorations, findings sidebar
- [ ] RAG query connected to `/analyze` response
- [ ] Scope manager sidebar
- [ ] API key auth + rate limiting
- [ ] Docker deployment on Hetzner via Coolify

### Phase 3 — Intelligence layer (weeks 7–9)
- [ ] Remaining scanner adapters: Gosec, Grype, TruffleHog, Nuclei
- [ ] Report generator (`/report/generate` + VS Code panel)
- [ ] Community intel DB schema + contribution endpoint
- [ ] Trust scoring pipeline (automatic + LLM plausibility check)
- [ ] MCP server deployment

### Phase 4 — Polish and launch (weeks 10–12)
- [ ] AGPL license headers, README, contribution guide
- [ ] VS Code Marketplace submission
- [ ] GitHub repo public
- [ ] Docs site
- [ ] Invited beta with 5–10 security researchers

---

## Existing Infrastructure (Do Not Rebuild)

| Component | Location | Notes |
|-----------|----------|-------|
| LiteLLM | (existing) | claude-primary (Claude Sonnet), qwen-primary (Qwen) |
| n8n | automation.elevatedautomationco.com | Telegram bot integration existing |
| MySQL | DigitalOcean | Zo adds tables, does NOT provision new DB |
| Supabase | (existing) | Available as fallback secrets store |
| Telegram bot | (existing token) | Reuse for alerts and human-in-loop |
| MacScan API | port 8765 | Do not conflict |
| Hetzner VPS | (existing) | Docker deploy via Coolify |

---

## Environment Variables Required

```
DATABASE_URL=mysql://...
REDIS_URL=redis://...
LITELLM_API_KEY=...
QDRANT_HOST=http://localhost:6333
QDRANT_API_KEY=...
GITHUB_TOKEN=...
```

---

## MCP Server Tools (vuln-intel)

Deployed as separate FastMCP processes on Hetzner VPS, exposed via SSE transport. Used by LiteLLM / Claude tool use (NOT by VS Code extension directly).

Tool definitions (from spec):
- `cve_lookup(cve_id)` → CVE details + EPSS score + KEV flag
- `find_similar(pattern, limit)` → RAG lookup over finding corpus
- `get_cwe_info(cwe_id)` → CWE description + extended details
- `search_nuclei_templates(template_type)` → Matching nuclei template metadata

---

*Last updated: 2026-04-20 | Source: CodeHunter_Technical_Brief_for_Zo-fa8a6695a026.docx*
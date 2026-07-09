# Mithril / CodeHunter Project

## Overview
Building two complementary security tools:
1. **MacScan** — improved 5-layer file security scanner (existing, being refined)
2. **CodeHunter** — VS Code extension + backend for bug bounty researchers (new)

---

## MacScan — File Security Gate

### What it does
Pre-execution file scanning for agents. Files are checked through 4 independent layers before being approved for execution.

### Architecture
```
Agent file drop → n8n webhook → MacScan FastAPI → 4 scan layers → verdict
                                                      ├── VirusTotal (hash lookup)
                                                      ├── ClamAV (signature scan)
                                                      ├── AST structural (pattern detect)
                                                      └── LLM screen (Qwen/LiteLLM injection/intent)
                                          clean → auto-approve
                                          flagged → Telegram alert w/ Approve/Block
```

### Files
```
Projects/MacScan/
  api/
    main.py              ← FastAPI service (all 4 scan layers)
    Dockerfile
    docker-compose.yml
    requirements.txt
  n8n/
    macscan_workflow.json ← n8n workflow (gate + Telegram human-in-loop)
  html/
    macscan.html         ← standalone browser UI (local + API modes)
```

### Improvements being made
- Better verdict thresholds
- AST pattern coverage expansion (more languages, more patterns)
- LLM screen prompt refinement
- HTML UI polish
- Dockerfile: add freshclam cron, better error handling

---

## CodeHunter — Argus IDE Extension

### What it does
VS Code extension that augments bug bounty researchers with:
- RAG-powered vulnerability intelligence layer (CVEs, GHSA, OSV, CISA KEV, Nuclei, EPSS)
- Scope-aware inline pattern highlighting on file open/save
- Scanner pipeline (Semgrep, Bandit, Trivy, Gitleaks) → normalized findings
- AI-assisted report generator with CVSS scoring
- Community intel DB (opt-in, anonymized, trust-scored)

### Spec
See full technical brief: `/home/.z/chat-uploads/CodeHunter_Technical_Brief_for_Zo-08d0d6ca303a.docx`

### Architecture
```
VS Code Extension (client)
    │
    ├─→ Backend API (FastAPI on Hetzner/Coolify)
    │       │
    │       ├─→ Scanner adapters (Semgrep, Bandit, Trivy, Gitleaks)
    │       ├─→ Qdrant RAG (hybrid vector + keyword search)
    │       ├─→ MySQL (user auth, community findings, trust scores)
    │       └─→ LiteLLM (report generation, trust scoring)
    │
    └─→ MCP Server (vuln-intel tools for LiteLLM agent layer)
```

### Files
```
Projects/CodeHunter/
  backend/
    app/
      main.py                 ← FastAPI entry
      routers/
        analyze.py            ← POST /analyze — scanner pipeline
        rag.py                 ← POST /rag/query — direct RAG
        report.py              ← POST /report/generate
        community.py           ← POST /community/contribute
        health.py              ← GET /health
      models/
        finding.py             ← Canonical Finding schema
        user.py                ← API key auth
      db/
        schema.sql             ← MySQL migrations
      scanners/
        base.py                ← Base adapter class
        semgrep.py
        bandit.py
        trivy.py
        gitleaks.py
      services/
        qdrant.py              ← Hybrid RAG search
        trust_scorer.py        ← Community trust pipeline
        embedding.py           ← BGE-M3 embedding pipeline
      config.py
      Dockerfile
      docker-compose.yml
      requirements.txt
  extension/
    src/
      extension.ts            ← Entry point
      commands/                ← Palette commands
      analyzers/               ← File analysis on save
      decorators/              ← Inline squiggles + hovers
      sidebar/                 ← Findings + Research + Scope panels
    package.json
    tsconfig.json
```

---

## Build Phases

### Phase 1 — MacScan improvements
- [ ] Expand AST patterns (add Go, Rust, PHP, Ruby)
- [ ] Refine LLM injection screen prompt
- [ ] Improve verdict threshold tuning
- [ ] Polish HTML UI
- [ ] Add YARA rules as Layer 5 in AST
- [ ] Better file type detection (magic bytes, not just extension)

### Phase 2 — CodeHunter Backend MVP
- [ ] MySQL schema + migrations
- [ ] Scanner adapters (Semgrep, Bandit, Trivy, Gitleaks)
- [ ] Qdrant collection setup + BGE-M3 embeddings
- [ ] API skeleton: /health, /analyze, /rag/query
- [ ] Auth: API key per user in MySQL
- [ ] Rate limiting (100/hr free, 1000/hr paid)
- [ ] Redis caching (embedding cache + result cache)

### Phase 3 — CodeHunter VS Code Extension MVP
- [ ] Extension scaffold + package.json
- [ ] File analysis on open/save (debounced 800ms)
- [ ] Inline decorations (yellow squiggle + hover card)
- [ ] Findings sidebar (tree grouped by severity)
- [ ] Research sidebar (RAG query box)
- [ ] Scope manager (paste scope text, LLM parses)
- [ ] Command palette: Generate Report, Contribute Finding

### Phase 4 — Intelligence layer
- [ ] Remaining scanner adapters (Gosec, Grype, TruffleHog, Nuclei)
- [ ] Report generator with CVSS scoring
- [ ] Community intel DB + contribution endpoint
- [ ] Trust scoring pipeline (automatic + LLM plausibility check)
- [ ] MCP server deployment (vuln-intel tools)

### Phase 5 — Polish + Launch
- [ ] AGPL license headers
- [ ] VS Code Marketplace submission
- [ ] GitHub repo public
- [ ] Docs site

---

## Existing Infrastructure (DO NOT REBUILD)
- LiteLLM: `claude-primary`, `qwen-primary` aliases
- n8n: `automation.elevatedautomationco.com`
- MySQL: DigitalOcean (add tables only)
- Supabase: fallback secrets store
- Telegram bot: existing token for alerts
- MacScan API: port 8765 (do not conflict)
- Hetzner VPS via Coolify: backend deployment target

## Env vars needed
```env
# CodeHunter Backend
DATABASE_URL=mysql+pymysql://user:pass@host:3306/codehunter
QDRANT_URL=http://qdrant:6333
QDRANT_COLLECTION=codehunter_vulns
REDIS_URL=redis://redis:6379
VT_API_KEY=...
LITELLM_BASE_URL=http://litellm:4000
LITELLM_API_KEY=...
CLAUDE_MODEL=claude-primary
QWEN_MODEL=qwen-primary
TELEGRAM_BOT_TOKEN=...
TELEGRAM_CHAT_ID=...
```

---

## Notes
- MacScan HTML UI lives at `Projects/MacScan/html/macscan.html`
- CodeHunter backend port: **8766** (avoids conflict with MacScan's 8765)
- All new code: MIT or AGPL license header
- Community findings: anonymized, opt-in only, trust-scored before entering shared RAG

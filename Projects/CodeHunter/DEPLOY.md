# CodeHunter — Deployment Guide

> Production-ready. Credentials go in `.env`. Everything else is automated.

---

## Prerequisites

```bash
# Required infrastructure (already provisioned per Mithril infra docs)
- MySQL (DigitalOcean)     → credentials in .env
- Redis                   → credentials in .env
- Qdrant (Hetzner VPS)    → URL in .env
- LiteLLM                 → URL + key in .env
- n8n (automation.elevatedautomationco.com)
- Docker + Docker Compose on Hetzner VPS
```

---

## Step 1 — Environment Variables

```bash
cd /home/workspace/Projects/CodeHunter
cp .env.example .env
# Edit .env with your credentials:
```

```env
# Database (DigitalOcean MySQL)
MYSQL_HOST=...
MYSQL_PORT=3306
MYSQL_USER=...
MYSQL_PASSWORD=...
MYSQL_DATABASE=codehunter

# Redis
REDIS_URL=redis://localhost:6379

# Qdrant (Hetzner)
QDRANT_URL=http://localhost:6333
QDRANT_COLLECTION=codehunter_vulns

# BGE-M3 Embedding Service (local or cloud)
BGE_EMBED_URL=http://localhost:8080
BGE_API_KEY=

# LiteLLM (reuse existing Mithril instance)
LITELLM_API_BASE=https://api.litellm.net
LLM_API_KEY=

# Telegram (reuse existing bot)
TELEGRAM_BOT_TOKEN=

# Optional
BGE_API_URL=http://localhost:8080
```

---

## Step 2 — MySQL Schema

```bash
# Run all Phase 1 migrations (creates tables + seeds test data)
mysql -h $MYSQL_HOST -u $MYSQL_USER -p$MYSQL_PASSWORD $MYSQL_DATABASE < migrations/001_initial_schema.sql
```

Tables created:
- `users` — API keys, tiers, active flag
- `findings` — scan results with canonical schema
- `community_findings` — opt-in anonymized submissions
- `trust_scores` — per-user trust pipeline
- `review_queue` — pending community submissions
- `api_key_log` — revocation audit trail

---

## Step 3 — Qdrant Collection

```bash
cd /home/workspace/Projects/CodeHunter
pip install qdrant-client
python3 src/rag/qdrant_setup.py

# Verify
curl http://localhost:6333/collections/codehunter_vulns
```

---

## Step 4 — Build Docker Image

```bash
cd /home/workspace/Projects/CodeHunter
docker build -t codehunter-api:0.2.0 -f Dockerfile .
docker tag codehunter-api:0.2.0 ghcr.io/mithril-security/codehunter-api:latest
docker push ghcr.io/mithril-security/codehunter-api:latest
```

Or use Coolify on Hetzner:
```
Repo: https://github.com/mithril-security/codehunter
Dockerfile: Dockerfile
Env: (paste .env contents)
Port: 8000
```

---

## Step 5 — n8n Feed Ingestion

In n8n at `automation.elevatedautomationco.com`:

1. Create workflows for each feed → POST to ingest hook
2. Endpoints per feed type:
   - NVD: `POST http://codehunter:8000/ingest` (batch CVE records)
   - GHSA: `POST http://codehunter:8000/ingest` (GitHub advisories)
   - OSV: `POST http://codehunter:8000/ingest` (OpenSSF vulnerability DB)
   - CISA KEV: `POST http://codehunter:8000/ingest` (known exploited vulns)
   - Nuclei: `POST http://codehunter:8000/ingest` (template metadata)
3. Schedule: every 6 hours for NVD/CISA KEV, daily for others
4. Auth header: `Authorization: Bearer <LLM_API_KEY>`

---

## Step 6 — VS Code Extension

```bash
cd vscode-extension
npm install
npm run compile

# Package for marketplace
npm install -g @vscode/vsce
vsce package --no-svg-covers

# For local dev:
# F5 in VS Code → Extension Development Host
# Or: Run > Start Debugging
```

**Extension settings** (`settings.json`):
```json
{
  "codehunter.apiBase": "http://localhost:8000",
  "codehunter.apiKey": "your-api-key",
  "codehunter.scanners": ["semgrep", "bandit", "trivy", "gitleaks"],
  "codehunter.debounceMs": 800,
  "codehunter.maxResults": 50
}
```

---

## Step 7 — MCP Server (for AI agents)

```bash
cd src/mcp
pip install fastmcp
python3 vuln_intel_server.py
# Runs on :8090 with SSE transport
# Connect via LiteLLM or Claude Code
```

---

## Step 8 — Auto-Semgrep Rules

```bash
# Generate rules from community findings + CVE patterns
python3 src/scanners/semgrep_rule_gen.py --output-dir data/semgrep_rules

# Auto-run every 30 minutes via cron
*/30 * * * * cd /codehunter && python3 src/scanners/semgrep_rule_gen.py --watch

# Register in Semgrep (CI/CD)
semgrep --config data/semgrep_rules/ ...
```

---

## Step 9 — Smoke Test

```bash
# API health
curl -H "Authorization: Bearer $CODEHUNTER_API_KEY" \
  http://localhost:8000/health

# Analyze a code snippet
curl -X POST http://localhost:8000/analyze \
  -H "Authorization: Bearer $CODEHUNTER_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"code": "password = getParameter(\"password\"); system(password);", "filename": "test.java"}'

# RAG query
curl -X POST http://localhost:8000/rag/query \
  -H "Authorization: Bearer $CODEHUNTER_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"query": "SQL injection in Python Flask login", "limit": 5}'

# Generate report
curl -X POST http://localhost:8000/report/generate \
  -H "Authorization: Bearer $CODEHUNTER_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"snippet": "query = db.execute(\"SELECT * FROM users WHERE id=\" + user_id)", "severity": "HIGH", "cwe_id": "CWE-89"}'

# Community contribute (no auth → anonymous)
curl -X POST http://localhost:8000/community/contribute \
  -H "Content-Type: application/json" \
  -d '{"snippet": "...", "title": "XSS in comment field", "severity": "HIGH", "cwe_id": "CWE-79"}'
```

---

## Docker Compose (full stack)

```yaml
services:
  api:
    image: ghcr.io/mithril-security/codehunter-api:0.2.0
    ports: ["8000:8000"]
    env_file: .env
    depends_on: [mysql, redis, qdrant]
    restart: unless-stopped

  mcp:
    image: ghcr.io/mithril-security/codehunter-api:0.2.0
    command: python3 src/mcp/vuln_intel_server.py
    ports: ["8090:8090"]
    env_file: .env
    restart: unless-stopped

  ingest-hook:
    image: ghcr.io/mithril-security/codehunter-api:0.2.0
    command: python3 src/backend/ingest_hook.py
    ports: ["8001:8001"]
    env_file: .env
    restart: unless-stopped

  mysql:
    image: mysql:8
    environment:
      MYSQL_ROOT_PASSWORD: ${MYSQL_PASSWORD}
      MYSQL_DATABASE: codehunter
    volumes: ["mysql_data:/var/lib/mysql"]
    restart: unless-stopped

  redis:
    image: redis:7-alpine
    ports: ["6379:6379"]
    restart: unless-stopped

  qdrant:
    image: qdrant/qdrant
    ports: ["6333:6333", "6334:6334"]
    volumes: ["qdrant_data:/qdrant/storage"]
    restart: unless-stopped

volumes:
  mysql_data:
  qdrant_data:
```

---

## Health Checks

```bash
# All services
curl http://localhost:8000/health -H "Authorization: Bearer $KEY"

# Redis
redis-cli ping

# Qdrant
curl http://localhost:6333/collections

# MySQL
mysql -h $MYSQL_HOST -u $MYSQL_USER -p$MYSQL_PASSWORD -e "SELECT 1"
```

---

## Troubleshooting

| Error | Fix |
|-------|-----|
| `mysql.connector.Error: Access denied` | Check `MYSQL_PASSWORD` / `MYSQL_DATABASE` |
| `qdrant: Connection refused` | `docker run qdrant/qdrant` or check port 6333 |
| `Redis: Connection refused` | `docker run redis:7-alpine` or check port 6379 |
| `bge-m3: Connection refused` | Set `BGE_EMBED_URL` or use OpenAI embeddings fallback |
| `rate limit: 429` | Wait 1hr (sliding window) or upgrade user tier |
| `semgrep: not found` | `docker exec codehunter-api pip install semgrep` |
| `ingest hook: 500` | Verify MySQL schema + Qdrant collection exist |

---

## Monitoring (reuse existing Telegram bot)

```bash
# Alert on health check failures
curl -s http://localhost:8000/health | grep '"status":"ok"' || \
  python3 -m alerts.telegram_alert "CodeHunter health check failed"
```

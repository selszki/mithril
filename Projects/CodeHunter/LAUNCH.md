# CodeHunter Launch Checklist

## Phase 4 — Polish & Launch (Weeks 10–12)

### Documentation ✅
- [x] README.md — Architecture, quick start, API reference
- [x] CONTRIBUTING.md — Guidelines + AGPL compliance note
- [x] docs/api/README.md — Complete endpoint reference
- [x] docs/community/README.md — Community intel DB explainer

### Legal ✅
- [x] LICENSE (AGPLv3 + commercial licensing contact)
- [x] CONTRIBUTING.md — AGPL notice for backend modifications

### Docker ✅
- [x] Dockerfile — Backend service
- [x] docker-compose.yml — Backend + Redis + Qdrant
- [x] docker-compose.mcp.yml — MCP server

### VS Code Extension ✅
- [x] Extension skeleton compiling
- [x] Auth + inline decorations + findings sidebar
- [x] RAG query panel + scope manager

---

## Pre-Launch Credentials Needed

Copy `.env.example` → `.env` and fill in:

```env
# MySQL (DigitalOcean — Mithril existing infra)
MYSQL_HOST=
MYSQL_PORT=3306
MYSQL_USER=
MYSQL_PASSWORD=
MYSQL_DATABASE=codehunter

# Qdrant (Docker on Hetzner via Coolify)
QDRANT_URL=http://localhost:6333

# Redis (same Hetzner box)
REDIS_URL=redis://localhost:6379

# LiteLLM (existing Mithril instance)
LITELLM_API_BASE=https://api.litellm.net
LITELLM_API_KEY=

# BGE Embedding Service (localhost or separate box)
BGE_EMBED_URL=http://localhost:8080
BGE_API_KEY=

# Telegram Alerts (reuse existing Mithril bot)
TELEGRAM_BOT_TOKEN=
TELEGRAM_CHAT_ID=

# Ollama (optional — for local models)
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=llama3.2
```

## Database Setup

```bash
# Run MySQL migrations
mysql -h $MYSQL_HOST -u $MYSQL_USER -p $MYSQL_DATABASE < migrations/001_initial_schema.sql

# Create indexes
mysql -h $MYSQL_HOST -u $MYSQL_USER -p $MYSQL_DATABASE < migrations/002_indexes.sql
```

## Deploy on Hetzner via Coolify

1. Connect Coolify to Hetzner server
2. Import `docker-compose.yml` as new application
3. Set environment variables from `.env`
4. Deploy — backend available at `http://<server>:8000`

## VS Code Marketplace Submission

1. `cd vscode-extension && vsce package` → generates `.vsix`
2. Create publisher at https://marketplace.visualstudio.com/manage
3. Upload `.vsix` via marketplace dashboard
4. Set categories: Security, Developer Tools, Productivity

## GitHub Repo Setup

```bash
git init
git add .
git commit -m "feat: CodeHunter v0.2.0 — scanner pipeline + hybrid RAG + MCP"
git remote add origin https://github.com/mithril-security/codehunter.git
git push -u origin main
```

## Beta Researcher Invite (5–10 from Mithril network)

1. Generate API keys for beta users
2. Send invite with: docs link, API key, Slack/Discord community link
3. Collect feedback via Telegram bot + GitHub issues

## Pre-Launch Security Review

- [ ] Run `nuclei -t data/nuclei_templates/` against staging
- [ ] Audit `/community/contribute` trust scoring for poisoning vectors
- [ ] Verify no PII in community finding submissions
- [ ] Test rate limiting with stress tool
- [ ] Review AGPL compliance for any proprietary dependencies

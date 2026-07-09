# CodeHunter — Phase 2 Build Checklist

**Phase 2:** VS Code MVP (target: weeks 4–6)
**Goal:** VS Code extension with inline decorations, findings sidebar, scope manager, API key auth, Docker deploy

---

## 2.1 VS Code Extension Core 🟢

- [x] 2.1.1 `package.json` — commands, config, viewsContainers, views (Findings/Research/Scope)
- [x] 2.1.2 `extension.ts` — activate/deactivate, file watcher, debounce logic
- [x] 2.1.3 `api/client.ts` — CodeHunterAPI class with all 5 endpoints
- [x] 2.1.4 `views/findings.ts` — FindingsTreeProvider, severity filter, file grouping
- [x] 2.1.5 `views/research.ts` — ResearchTreeProvider, RAG query results display
- [x] 2.1.6 `views/scope.ts` — ScopeTreeProvider, in/out scope parsing
- [x] 2.1.7 `webview/reportPanel.ts` — ReportPanel with copy-to-clipboard
- [x] 2.1.8 `types.ts` — shared Finding, ScanResponse, RAGResult, AnalyzeOptions interfaces
- [x] 2.1.9 `tsconfig.json` — TypeScript config for VS Code extension target

**Status:** ✅ Core files complete. Extension skeleton ready for npm install + compile.
**Next:** Run `npm install && npm run compile` in `vscode-extension/` to generate `out/extension.js`

---

## 2.2 Inline Decorations + Debounce 🟡

- [ ] 2.2.1 Severity-based underline colors (CRITICAL=red, HIGH=orange, MEDIUM=yellow, LOW=blue)
- [ ] 2.2.2 Hover card on decoration with title + severity + similar findings count
- [ ] 2.2.3 Per-editor decoration management (avoid global state pollution)
- [ ] 2.2.4 Debounce 800ms after save before firing /analyze

**Reference:** `SPEC.md §7.2` — "On file open/save: debounce 800ms, call /analyze, render inline decorations"

---

## 2.3 Scope Manager Sidebar 🟡

- [ ] 2.3.1 LLM-assisted scope parsing (fallback: regex parser already in scope.ts)
- [ ] 2.3.2 Scope stored per workspace (`.vscode/settings.json` — not synced to server)
- [ ] 2.3.3 Scope sent with every `/analyze` request
- [ ] 2.3.4 Out-of-scope findings suppressed at backend (returns `suppressed: true` flag)

**Reference:** `SPEC.md §7.3`

---

## 2.4 Command Palette Commands 🟡

- [x] 2.4.1 `CodeHunter: Analyze File` ✅
- [x] 2.4.2 `CodeHunter: Generate Report` ✅
- [x] 2.4.3 `CodeHunter: Contribute Finding` (opt-in consent dialog) ✅
- [x] 2.4.4 `CodeHunter: Set Program Scope` ✅
- [x] 2.4.5 `CodeHunter: Query Intelligence` (RAG sidebar) ✅
- [ ] 2.4.6 `CodeHunter: Toggle Severity Filter` (context menu)

---

## 2.5 API Key Auth + Rate Limiting 🟡

- [ ] 2.5.1 API key field in Settings UI (codehunter.apiKey)
- [ ] 2.5.2 Bearer token middleware on all /analyze, /rag/query, /report/generate, /community/contribute
- [ ] 2.5.3 Rate limit middleware: 100 req/hr free, 1000/hr paid (Redis-backed)
- [ ] 2.5.4 API key stored in MySQL `users` table, validated on each request

---

## 2.6 Docker Deployment via Coolify 🟡

- [ ] 2.6.1 Update `Dockerfile` to install all scanner binaries (Semgrep, Bandit, Trivy, Gitleaks)
- [ ] 2.6.2 `docker-compose.yml` with API + Qdrant + Redis
- [ ] 2.6.3 Coolify deployment config (repo link + env vars)
- [ ] 2.6.4 Health check endpoint (`GET /health`) verified
- [ ] 2.6.5 Environment variable documentation for Hetzner deployment

---

## Phase 2 Completion Status

| Item | Description | Status |
|------|-------------|--------|
| VS Code extension core | All 9 files (commands, views, API, types) | ✅ |
| Inline decorations | Severity colors + hover cards | 🟡 |
| Scope manager | Parse + store + suppress | 🟡 |
| Command palette | 5/6 commands | 🟡 |
| API key auth | Bearer middleware + rate limiting | 🟡 |
| Docker + Coolify | Full stack deploy | 🟡 |

**Overall Phase 2: ~60% complete**
**Next: Phase 3 — Intelligence Layer (scanner adapters 5-8, report generator, trust scoring, MCP)**
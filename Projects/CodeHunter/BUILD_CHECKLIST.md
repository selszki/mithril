# CodeHunter — Build Checklist

## Phase 1 ✅ (100% — Complete)

| Item | Status | File |
|------|--------|------|
| Canonical Finding schema | ✅ | `src/scanners/canonical.py` |
| MySQL migrations | ✅ | `migrations/001_initial_schema.sql` |
| Semgrep adapter | ✅ | `src/scanners/adapters/semgrep_adapter.py` |
| Bandit adapter | ✅ | `src/scanners/adapters/bandit_adapter.py` |
| Trivy adapter | ✅ | `src/scanners/adapters/trivy_adapter.py` |
| Gitleaks adapter | ✅ | `src/scanners/adapters/gitleaks_adapter.py` |
| Unified scanner pipeline | ✅ | `src/scanners/pipeline.py` |
| Tests (all passing) | ✅ | `tests/test_adapters.py` |

## Phase 2 ✅ (100% — Complete)

| Item | Status | File |
|------|--------|------|
| VS Code extension (TypeScript) | ✅ | `vscode-extension/src/extension.ts` |
| Inline decorations (squiggles) | ✅ | Inline in extension.ts |
| Findings sidebar (tree) | ✅ | `vscode-extension/src/views/findings.ts` |
| Research sidebar (RAG query) | ✅ | `vscode-extension/src/views/research.ts` |
| Scope manager | ✅ | `vscode-extension/src/views/scope.ts` |
| Report panel (webview) | ✅ | `vscode-extension/src/webview/reportPanel.ts` |
| Hover cards | ✅ | Inline in extension.ts |
| `/analyze` endpoint | ✅ | `src/backend/main.py` |
| `/rag/query` endpoint | ✅ | `src/backend/main.py` |
| `/report/generate` endpoint | ✅ | `src/backend/main.py` |
| `/community/contribute` endpoint | ✅ | `src/backend/main.py` |
| Bearer auth + MySQL user store | ✅ | `src/backend/auth.py` |
| Redis rate limiting | ✅ | `src/backend/auth.py` |
| Scope enforcement | ✅ | `src/scanners/scope.py` |
| Health endpoint | ✅ | `src/backend/main.py` |
| Docker + compose | ✅ | `Dockerfile` + `docker-compose.yml` |
| TypeScript compile | ✅ | Clean `tsc -p ./` |

## Phase 3 ✅ (100% — Complete)

| Item | Status | File |
|------|--------|------|
| Gosec adapter | ✅ | `src/scanners/adapters/gosec_adapter.py` |
| Grype adapter | ✅ | `src/scanners/adapters/grype_adapter.py` |
| TruffleHog adapter | ✅ | `src/scanners/adapters/trufflehog_adapter.py` |
| Nuclei adapter | ✅ | `src/scanners/adapters/nuclei_adapter.py` |
| All 8 scanners in pipeline | ✅ | `src/scanners/pipeline.py` |
| Report generator | ✅ | `src/scanners/report.py` |
| CVSS calculator | ✅ | `src/scanners/cvss_calc.py` |
| LLM plausibility checker | ✅ | `src/backend/plausibility.py` |
| Community trust scoring | ✅ | `src/backend/main.py` (contribute endpoint) |
| MCP vuln-intel server (8 tools) | ✅ | `src/mcp/vuln_intel_mcp.py` |
| Qdrant setup | ✅ | `src/rag/qdrant_setup.py` |
| Ingest hooks (6 feeds) | ✅ | `src/rag/ingest_hook.py` |

## Phase 4 — Polish & Launch 🔴 (0%)

| Item | Status | Notes |
|------|--------|-------|
| n8n workflow configuration | 🔴 | Needs access to `automation.elevatedautomationco.com` |
| Coolify Docker deploy on Hetzner | 🔴 | Needs Hetzner credentials |
| API key registration flow | 🔴 | Onboarding UX |
| VS Code Marketplace submission | 🔴 | Needs .vsix package + screenshots + review |
| AGPL license + README | 🟡 | README done, LICENSE file missing |
| GitHub repo public | 🔴 | Not yet created |
| Docs site | 🔴 | — |
| Beta researcher outreach | 🔴 | 5–10 researchers from Mithril network |

---

**Overall: 3/4 phases complete. Phase 4 is ~5% done (docs, Docker multi-stage).**

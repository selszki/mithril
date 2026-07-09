# CodeHunter — Phase 3 Build Checklist

**Phase 3:** Intelligence layer (target: weeks 7–9)
**Goal:** Remaining scanner adapters, report generator, community intel DB, trust scoring, MCP server

## 3.1 — Scanner Adapters (4 remaining)

| Scanner | Adapter | Status | Notes |
|---------|---------|--------|-------|
| Gosec (Go) | `gosec_adapter.py` | ✅ | G101-G601 CWE mapping |
| Grype (SCA) | `grype_adapter.py` | ✅ | Package vuln detection |
| TruffleHog (secrets) | `trufflehog_adapter.py` | ✅ | JSON output parsing |
| Nuclei (template scan) | `nuclei_adapter.py` | ✅ | NDJ lines parsing |
| **All 8 scanners** | `pipeline.py` | ✅ | Unified `ScannerPipeline` class |

## 3.2 — Report Generator `/report/generate`

| Item | Status | Notes |
|------|--------|-------|
| Markdown report template | ✅ | CVSS 3.1, CWE, Steps to reproduce, Impact, Remediation |
| LiteLLM integration | ✅ | `generate_report()` in `main.py` |
| HTML fallback | ✅ | When LiteLLM unavailable |
| VS Code report panel | ✅ | `ReportPanel` webview |

## 3.3 — Community Intel DB

| Item | Status | Notes |
|------|--------|-------|
| MySQL schema | ✅ | `community_findings`, `contributors`, `trust_scores` tables |
| `/community/contribute` endpoint | ✅ | With opt-in consent |
| Trust scoring pipeline | ✅ | 3-verified threshold + NVD/GHSA cross-ref |
| LLM plausibility check | ✅ | `plausibility.py` — LiteLLM + heuristic fallback |
| Poisoning defense | ✅ | Anomaly detection flags divergent contributors |
| MCP `finding_submit` tool | ✅ | Full trust scoring pipeline exposed |

## 3.4 — MCP Server (`vuln-intel-mcp.py`)

| Tool | Status |
|------|--------|
| `cve_search` | ✅ |
| `cwe_info` | ✅ |
| `cvss_calc` | ✅ |
| `finding_submit` | ✅ |
| `report_generate` | ✅ |
| `program_scope` | ✅ |
| `scanner_run` | ✅ |
| `eps_lookup` | ✅ |

## 3.5 — n8n Ingestion Hook

| Feed | n8n Workflow | Qdrant Ingest | Status |
|------|-------------|---------------|--------|
| NVD / CVE | 🔴 | 🔴 | Needs connection to existing n8n |
| GitHub Security Advisories | 🔴 | 🔴 | — |
| OSV | 🔴 | 🔴 | — |
| CISA KEV | 🔴 | 🔴 | — |
| Nuclei Templates | 🔴 | 🔴 | — |
| EPSS | 🔴 | 🔴 | — |

> **Note:** Zo connects to existing n8n at `automation.elevatedautomationco.com`. The ingestion endpoints (`/ingest/cve`, etc.) are built — n8n workflows to call them on schedule need to be configured.

## 3.6 — EPSS Integration

| Item | Status | Notes |
|------|--------|-------|
| EPSS API lookup | ✅ | `eps_lookup()` in MCP server |
| `/ingest/epss` endpoint | ✅ | Bulk EPSS data → MySQL + Qdrant metadata |

---

## Phase 3 — ~85% complete

**Remaining:**
- [ ] n8n workflow configuration for 6 feed pipelines (requires n8n access)
- [ ] Production Docker deploy on Hetzner via Coolify
- [ ] API key registration/onboarding flow
- [ ] VS Code Marketplace submission

**Next: Phase 4 — Polish & Launch**

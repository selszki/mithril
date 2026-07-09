# CodeHunter — Bug Bounty Research Platform

> RAG-powered vulnerability intelligence for security researchers. VS Code extension + backend API.

## Architecture

```
VS Code Extension (client)
    │
    ├─→ Backend API (FastAPI)
    │       ├─→ Scanner adapters (Semgrep, Bandit, Trivy, Gitleaks)
    │       ├─→ Qdrant RAG (hybrid vector + keyword search)
    │       ├─→ MySQL (user auth, community findings, trust scores)
    │       └─→ LiteLLM (report generation, trust scoring)
    │
    └─→ MCP Server (vuln-intel tools for AI agent layer)
```

## Quick Start

```bash
pip install -e .
API_KEY=ch_live_xxx python -m backend.main   # Start API on port 8766
```

## Key Features

- **Scanner Pipeline**: Semgrep, Bandit, Trivy, Gitleaks, Gosec, Grype, Nuclei, TruffleHog
- **RAG Intelligence**: Hybrid search across CVEs, GHSAs, OSV, CISA KEV, Nuclei templates
- **Code Similarity**: Find vulnerability patterns by code similarity (BGE-M3 embeddings)
- **CVSS Scoring**: Automatic CVSS 3.1 scoring from vector strings
- **EPSS + Exploitability**: EPSS scoring + CISA exploitability check
- **Community Intel**: Opt-in, anonymized, trust-scored findings from researchers
- **MCP Server**: Tool layer for AI agents to query CVE/CWE data

## API Endpoints

```
GET  /health                          → service health
POST /analyze                          → run scanner pipeline on code
POST /rag/query                        → RAG query across vulnerability DB
POST /report/generate                  → generate structured bug report
POST /community/contribute            → submit community finding
GET  /community/leaderboard           → researcher rankings
GET  /cve/{cve_id}                     → CVE details from NVD
GET  /cwe/{cwe_id}                     → CWE details
```

## MITHRIL Design Checklist

- **Sovereignty**: Researchers own their findings; data stays in your DB
- **AI as amplifier**: AI assists report writing, not replaces researcher judgment
- **Defense in depth**: Multiple scanners + RAG + community trust scoring
- **Open by default**: Sigma rules and community findings are open/contributable
- **Self-hostable**: Single Docker container, bring your own Qdrant + MySQL

## License

AGPL (open) / Commercial (dual-license) — Mithril Security Cooperative

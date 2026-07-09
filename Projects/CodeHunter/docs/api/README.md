# API Reference

Base URL: `https://api.codehunter.dev/v1`

Authentication: `Authorization: Bearer <api_key>`

All endpoints return JSON. Errors return `{ "detail": "..." }`.

## Rate Limits

| Tier | Limit |
|------|-------|
| Free | 100 req/hr |
| Pro | 1,000 req/hr |
| Team | 10,000 req/hr |

## Endpoints

### `GET /health`
Health check. Requires auth.

### `POST /analyze`
Run scanner pipeline against code.

```json
{
  "code": "const x = process.env.SECRET",
  "filename": "auth.js",
  "language": "javascript",
  "scope_text": "program: *.example.com\n...",
  "use_scanners": ["semgrep", "gitleaks"]
}
```

### `POST /rag/query`
Hybrid RAG search (CVEs + descriptions).

```json
{ "query": "SQL injection in login endpoint", "limit": 10 }
```

### `POST /code-similarity/search`
Find similar vulnerable code patterns.

```json
{ "snippet": "query = 'SELECT * FROM users WHERE id=' + id", "language": "python", "limit": 5 }
```

### `POST /report/generate`
Generate structured bug bounty report.

```json
{ "snippet": "...", "severity": "HIGH", "cwe_id": "CWE-89", "impact": "..." }
```

### `POST /community/contribute`
Submit anonymized finding. Trust-scored before entering shared intel DB.

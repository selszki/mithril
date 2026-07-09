# Community Intel Database

CodeHunter's community intel DB is a trust-scored repository of anonymized
vulnerability findings contributed by security researchers worldwide.

## How It Works

1. Researcher submits a finding via `/community/contribute` (API or VS Code extension)
2. Trust scoring runs (automatic cross-ref + LLM plausibility check)
3. If trust score ≥ 0.6 → finding enters shared Qdrant collection
4. All users benefit from community intelligence on every scan

## Trust Scoring Pipeline

```
New contributor → held in review until 3 findings verified
                        ↓
        Auto cross-ref against NVD/GHSA
        (CWE + language + framework match → +0.2)
                        ↓
        LLM plausibility check (Claude)
        (flags implausible claims)
                        ↓
        Trust score ≥ 0.6 → embedded into Qdrant
        Trust score < 0.6 → review queue
                        ↓
        Anomaly detection
        (if findings diverge from corpus → human review)
```

## Categories

- **Scanner Rules**: Semgrep rules auto-generated from community findings
- **Vulnerability Patterns**: CVE + code snippet pairs
- **Scope Templates**: Bug bounty program scope patterns
- **Remediation Guides**: Shared fix strategies

## Privacy

- All contributions are anonymized (no PII stored)
- Source code snippets are retained for similarity matching only
- Researchers can delete their contributions by ID
- Trust scores are aggregate-only, not publicly linked to users

## Data Retention

| Data Type | Retention |
|-----------|-----------|
| Anonymized findings | Forever (community good) |
| Trust scores | Per-user, deletable on request |
| Raw snippets | Encrypted at rest |

Contact: privacy@mithril.security for data deletion requests.

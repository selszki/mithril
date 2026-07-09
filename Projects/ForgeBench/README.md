

---

## ForgeBench ↔ RedFlag Integration

ForgeBench is complementary to RedFlag's Agent Observer module. They share the same anti-pattern taxonomy but serve different use cases:

| | ForgeBench | RedFlag Agent Observer |
|--|-----------|------------------------|
| **Mode** | On-demand scanning | Continuous monitoring |
| **Input** | Any code file/dir | Autonomous agent commits |
| **Trigger** | Manual or CI/CD | Webhook push or polling |
| **Output** | CLI report | Stored in RedFlag DB + alerts |

### Regression Mode

When combined with RedFlag, ForgeBench runs in **regression mode**:

```bash
REDFLAG_DB=/tmp/redflag_monitor.db \
  python src/scanner/forge_scanner.py . --regression \
  --ref-db /tmp/redflag_chroma
```

This reads `code_review_reports` from RedFlag's SQLite DB and reports any agents whose latest score dropped **>10 points** vs their rolling 5-commit average — enabling post-commit CI gates and trend analysis.

### Shared Pattern Taxonomy

Both ForgeBench and RedFlag CodeAnalyzer use the same AntiPattern registry. The pattern IDs are deliberately shared:

- `SQL_INJECTION_RISK` → RedFlag `CodeAnalyzer` + ForgeBench
- `HARDCODED_SECRET` → Both
- `TODO_STUB`, `EMPTY_HANDLER` → Both

This means a finding in ForgeBench corresponds to the same root cause as a RedFlag alert.

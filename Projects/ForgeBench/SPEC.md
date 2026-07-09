# ForgeBench — Product Specification

## Overview

**ForgeBench** is an on-demand AI-written code stress tester that scans source code, GitHub repositories, or directory trees and reports findings against a curated registry of anti-patterns proven to occur disproportionately in LLM-generated code.

**Type:** CLI tool + REST API
**Language:** Python 3.12+
**License:** MIT / AGPL-3.0 (dual)
**Owner:** MITHRIL Security Cooperative

---

## Core Functionality

### Anti-Pattern Registry (27 categories, 5 severity levels)

| ID | Name | Severity | Category | AI-Specific |
|----|------|----------|----------|-------------|
| `TODO_STUB` | TODO / FIXME / Stub Implementation | HIGH | completeness | ✓ |
| `HALLUCINATED_IMPORT` | Hallucinated / Non-Existent Import | HIGH | completeness | ✓ |
| `EMPTY_HANDLER` | Empty Exception Handler (pass) | MEDIUM | completeness | |
| `FAKE_TEST` | Fake / Tautological Test | HIGH | completeness | ✓ |
| `NULL_SILENCE` | Missing Null / Index Guard | HIGH | completeness | |
| `HARDCODED_SECRET` | Hardcoded Secret / API Key | CRITICAL | security | |
| `SQL_INJECTION_RISK` | SQL String Interpolation (Injection Risk) | CRITICAL | security | |
| `PATH_TRAVERSAL` | Unsanitized Path Concatenation | HIGH | security | |
| `WEAK_CRYPTO` | Weak / Deprecated Crypto | HIGH | security | |
| `INSECURE_TEMP` | Insecure Temporary File | MEDIUM | security | |
| `N_PLUS_1` | N+1 Query Pattern | HIGH | performance | ✓ |
| `O_N_SQUARED` | Nested Loop O(n²) or Worse | MEDIUM | performance | |
| `STRING_CONCAT_LOOP` | String Concatenation in Loop | MEDIUM | performance | |
| `NO_STREAM_BATCH` | Unbatched I/O Operations | MEDIUM | performance | ✓ |
| `NO_TIMEOUT` | Network Call Without Timeout | MEDIUM | performance | |
| `OVER_ENGINEERING` | Over-Engineered Abstraction | LOW | architecture | ✓ |
| `GOD_OBJECT` | God Object / Feature Envy | MEDIUM | architecture | |
| `CIRCULAR_DEPENDENCY` | Circular Import / Dependency | MEDIUM | architecture | |
| `COPY_PASTE_REUSE` | Context Blindness — Duplicated Logic | MEDIUM | architecture | ✓ |
| `MAGIC_NUMBER` | Magic Number / Hardcoded Literal | LOW | style | |
| `MEANINGLESS_NAME` | Meaningless / Generic Variable Name | LOW | style | ✓ |
| `DEAD_CODE` | Dead Code / Unused Import | LOW | style | ✓ |
| `TYPE_ANY_CAST` | Type Workaround / as any | MEDIUM | style | |
| `INCONSISTENT_PATTERNS` | Inconsistent Formatting / Naming | LOW | style | |
| `COPY_PASTE_CODE` | Copy-Paste Without Adaptation | HIGH | completeness | ✓ |
| `UNNECESSARY_IF_TRUE` | Unnecessary Conditional (`if True:`) | LOW | style | |
| `BROKEN_REFACTOR` | Incomplete Refactor / Wrong Abstraction | HIGH | architecture | ✓ |

### Architecture Benchmarks (5 patterns)

| Pattern | Description |
|---------|-------------|
| `error_handling` | Errors logged, reported, recoverable — never silently swallowed |
| `input_validation` | All external input must be validated |
| `db_connection_pooling` | DB connections must use pooling and context managers |
| `async_pattern` | Async I/O must not use blocking calls in the event loop |
| `secrets_management` | Secrets loaded from env vars, never hardcoded |

### Severity Levels

- `CRITICAL` — Exploitable, immediate risk (e.g., hardcoded secret, SQL injection)
- `HIGH` — Likely to cause bugs or security issues (e.g., TODO stubs, N+1)
- `MEDIUM` — Performance or maintainability impact
- `LOW` — Style and convention issues

---

## Scoring Engine

### Formula

```
score = max(0, 100 − Σ(SEVERITY × CONFIDENCE × PREVALENCE))
```

| Severity | Weight |
|----------|--------|
| CRITICAL | 25 |
| HIGH | 15 |
| MEDIUM | 7 |
| LOW | 2 |

**CONFIDENCE** = detection reliability multiplier (0.5–1.0), based on pattern precision.

**PREVALENCE** = how often the pattern appears in the scan (1.0 = frequent, 0.5 = rare).

### Grade Tiers

| Score Range | Grade | Interpretation |
|-------------|-------|----------------|
| 90–100 | **A** | Production-ready, minimal issues |
| 75–89 | **B** | Minor issues, acceptable with review |
| 60–74 | **C** | Moderate issues, remediation recommended |
| 40–59 | **D** | Significant anti-patterns, needs work |
| 0–39 | **F** | Critical failures, not production-ready |

---

## CLI Interface (`src/cli.py`)

```bash
forgebench scan <path> [options]
forgebench scan /path/to/code --format html --output report.html
forgebench scan https://github.com/user/repo --format json
forgebench scan . --format markdown --threshold HIGH
```

**Options:**
- `<path>` — File, directory, or `https://github.com/...` URL
- `--format {json|html|markdown|summary}` — Output format (default: summary)
- `--output <file>` — Write output to file
- `--threshold {CRITICAL|HIGH|MEDIUM|LOW}` — Minimum severity to report
- `--extensions` — Comma-separated list of extensions to scan (default: .py,.js,.ts,.tsx,.go,.rs,.java,.cs)
- `--exclude` — Comma-separated patterns to exclude (node_modules, __pycache__, .git, venv)
- `--regression` — Run in RedFlag regression mode (reads RedFlag DB)
- `--ref-db` — Path to RedFlag ChromaDB reference

**Exit codes:**
- `0` — Scan complete, no CRITICAL/HIGH issues
- `1` — CRITICAL/HIGH issues found
- `2` — Scan error

---

## API Server (`src/api/main.py`)

**Base URL:** `http://localhost:8090` (dev), `/api/v1` (production prefix)

### Endpoints

#### `POST /scan`
Start a new scan job.

**Request body:**
```json
{
  "path": "/path/to/code",
  "source_type": "local|github",
  "format": "json|html|markdown",
  "threshold": "MEDIUM",
  "extensions": [".py", ".js"],
  "exclude_patterns": ["node_modules", "__pycache__"]
}
```

**Response:**
```json
{
  "job_id": "uuid-v4",
  "status": "queued",
  "created_at": "2025-01-01T00:00:00Z"
}
```

#### `GET /scan/{job_id}/status`
Poll scan job status.

**Response:**
```json
{
  "job_id": "uuid-v4",
  "status": "completed|running|failed|queued",
  "progress": 85,
  "started_at": "2025-01-01T00:00:00Z",
  "completed_at": "2025-01-01T00:00:05Z"
}
```

#### `GET /scan/{job_id}/report`
Get full scan report.

**Response:** Full `ScanResult` object (see models).

#### `GET /scan/{job_id}/report/summary`
Get summary only.

**Response:**
```json
{
  "job_id": "uuid-v4",
  "overall_score": 82,
  "grade": "B",
  "total_findings": 14,
  "by_severity": {"CRITICAL": 0, "HIGH": 2, "MEDIUM": 5, "LOW": 7},
  "by_category": {"security": 3, "completeness": 5, "performance": 4},
  "ai_specific_count": 6,
  "files_scanned": 12
}
```

### Health Check

#### `GET /health`
```json
{"status": "ok", "version": "1.0.0", "jobs_in_queue": 3}
```

---

## Pydantic Models (`src/api/models.py`)

```python
class ScanRequest(BaseModel):
    path: str                           # Required
    source_type: Literal["local","github"] = "local"
    format: Literal["json","html","markdown","summary"] = "summary"
    threshold: Literal["CRITICAL","HIGH","MEDIUM","LOW"] = "MEDIUM"
    extensions: list[str] | None = None
    exclude_patterns: list[str] | None = None

class AntiPatternFinding(BaseModel):
    pattern_id: str
    pattern_name: str
    severity: str
    category: str
    file: str
    line: int
    matched_text: str
    context: str
    ai_specific: bool
    fix: str
    references: list[str]
    confidence: float

class ArchitectureViolation(BaseModel):
    pattern: str
    description: str
    status: Literal["GOOD","BAD"]
    file: str
    severity: str
    recommendation: str

class ScanResult(BaseModel):
    job_id: str
    status: str
    overall_score: int
    grade: str
    findings: list[AntiPatternFinding]
    architecture_violations: list[ArchitectureViolation]
    summary: ScanSummary
    scanned_files: list[str]
    scan_duration_ms: int

class ScanSummary(BaseModel):
    files_scanned: int
    total_findings: int
    by_severity: dict[str, int]
    by_category: dict[str, int]
    ai_specific_count: int
    architecture_violations: int
    score_breakdown: dict[str, float]
```

---

## File Scanner (`src/scanner/file_scanner.py`)

- Accepts file path, directory, or GitHub URL (`https://github.com/user/repo`)
- GitHub: `git clone --depth 1` into temp dir, scan, then delete
- File extension filter (default: `.py`, `.js`, `.ts`, `.tsx`, `.go`, `.rs`, `.java`, `.cs`)
- Exclude patterns: `node_modules`, `__pycache__`, `.git`, `venv`, `.venv`, `.pytest_cache`, `build`, `dist`
- Recursive directory traversal
- Binary file safe (skip with warning)
- Progress reporting for large repos

---

## Language Detectors (`src/scanner/detectors/`)

Each detector uses the appropriate parsing strategy:

| Detector | Strategy | Files |
|----------|----------|-------|
| `python_detector.py` | AST parsing via `ast` module | `.py` |
| `javascript_detector.py` | Regex + AST via `esprima` or similar | `.js`, `.mjs` |
| `typescript_detector.py` | Regex + AST via `typescript` or similar | `.ts`, `.tsx` |
| `generic_detector.py` | Regex patterns only (fallback for all other extensions) | all others |

All detectors implement:

```python
class BaseDetector:
    def scan(self, path: Path, content: str) -> list[Finding]: ...
    def supports(self, extension: str) -> bool: ...
```

---

## Report Formats (`src/reporters/report_generator.py`)

### JSON
Structured output with full finding details, score breakdown, and metadata.

### HTML
Styled single-page report with:
- Score badge (A–F) with color coding
- Severity breakdown table
- Category distribution chart
- Finding cards with code context
- Architecture violations section
- Filter controls

### Markdown
GitHub-flavored markdown with:
- Summary table
- Finding list grouped by severity
- Code blocks with line numbers
- Architecture findings

---

## Architecture

```
forgebench/
├── SPEC.md
├── README.md
├── deploy.sh
├── pyproject.toml
├── src/
│   ├── __init__.py
│   ├── analyzer/
│   │   ├── __init__.py
│   │   └── anti_patterns.py      # 27 anti-pattern definitions
│   ├── scanner/
│   │   ├── __init__.py
│   │   ├── file_scanner.py       # Directory/GitHub scanner
│   │   └── detectors/
│   │       ├── __init__.py
│   │       ├── python_detector.py
│   │       ├── javascript_detector.py
│   │       ├── typescript_detector.py
│   │       └── generic_detector.py
│   ├── scorer/
│   │   ├── __init__.py
│   │   └── scorer.py              # Scoring engine
│   ├── reporters/
│   │   ├── __init__.py
│   │   └── report_generator.py   # JSON/HTML/Markdown output
│   ├── api/
│   │   ├── __init__.py
│   │   ├── models.py             # Pydantic models
│   │   └── main.py               # FastAPI server
│   └── cli.py                    # Click CLI
└── tests/
    ├── __init__.py
    ├── conftest.py
    ├── test_scorer.py
    └── test_detectors.py
```

---

## RedFlag Integration

ForgeBench shares its anti-pattern taxonomy with RedFlag's CodeAnalyzer. In regression mode, ForgeBench reads `code_review_reports` from RedFlag's SQLite DB and reports any agents whose latest score dropped **>10 points** vs their rolling 5-commit average.

```bash
REDFLAG_DB=/tmp/redflag_monitor.db \
  python -m forgebench scan . --regression --ref-db /tmp/redflag_chroma
```

---

## Version

**1.0.0** — Initial release
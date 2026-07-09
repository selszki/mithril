"""
Pydantic request/response models for CodeHunter API
"""
from pydantic import BaseModel, Field
from typing import Optional, Literal

Severity = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
Tier = Literal["free", "paid"]
Confidence = Literal["HIGH", "MEDIUM", "LOW"]

# ── Analyze ────────────────────────────────────────────────────────────────────
class AnalyzeRequest(BaseModel):
    code: str = Field(..., description="Source code to analyze")
    filename: Optional[str] = Field(None, description="Filename for language detection")
    language: Optional[str] = Field(None, description="Override language (python, javascript, etc.)")
    scope_text: Optional[str] = Field(None, description="Bug bounty program scope text")
    use_scanners: list[str] = Field(
        ["semgrep", "bandit", "trivy", "gitleaks"],
        description="Which scanners to run"
    )

class FindingModel(BaseModel):
    id: str
    title: str
    severity: Severity
    scanner_source: str
    cwe_id: Optional[str] = None
    cve_id: Optional[str] = None
    file_path: Optional[str] = None
    line_start: Optional[int] = None
    line_end: Optional[int] = None
    snippet: Optional[str] = None
    description: Optional[str] = None
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    remediation: Optional[str] = None
    confidence: Confidence = "MEDIUM"
    is_verified: bool = False
    is_false_positive: bool = False
    # EPSS — Exploit Prediction Scoring System (FIRST.org)
    epss_score: Optional[float] = None       # 0.0-1.0, probability of exploitation
    epss_percentile: Optional[float] = None # 0.0-1.0, percentile rank
    is_exploited: bool = False               # True if in CISA KEV (known exploited)
    risk_score: Optional[float] = None      # Combined CVSS x EPSS geometric mean

class AnalyzeResponse(BaseModel):
    findings: list[FindingModel]
    scan_time_ms: int
    scanners_run: list[str]
    suppressed_count: int = 0

# ── RAG Query ─────────────────────────────────────────────────────────────────
class RagQueryRequest(BaseModel):
    query: str = Field(..., description="Natural language query")
    limit: int = Field(10, ge=1, le=100, description="Max results")
    language: Optional[str] = Field(None, description="Filter by language")
    severity: Optional[Severity] = Field(None, description="Filter by minimum severity")

class RagResult(BaseModel):
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    title: str
    description: str
    severity: str
    cvss_score: Optional[float] = None
    source: str
    tags: list[str] = []
    score: float = Field(..., description="Relevance score 0-1")
    matched_code: Optional[str] = None

class RagQueryResponse(BaseModel):
    results: list[RagResult]
    query: str
    total: int

# ── Report Generation ──────────────────────────────────────────────────────────
class ReportRequest(BaseModel):
    snippet: str = Field(..., description="Vulnerable code snippet")
    file_path: Optional[str] = None
    language: Optional[str] = None
    title: Optional[str] = None
    severity: Optional[Severity] = None
    cvss_vector: Optional[str] = Field(None, description="CVSS 3.1 vector string")
    cwe_id: Optional[str] = None
    cve_id: Optional[str] = None
    impact: Optional[str] = None
    remediation: Optional[str] = None

class ReportResponse(BaseModel):
    markdown: str
    html: str
    cvss_score: Optional[float] = None
    cvss_severity: Optional[str] = None

# ── Community Contribution ─────────────────────────────────────────────────────
class ContributeRequest(BaseModel):
    snippet: str
    file_path: Optional[str] = None
    title: Optional[str] = None
    severity: Optional[Severity] = None
    cwe_id: Optional[str] = None
    cve_id: Optional[str] = None
    description: Optional[str] = None
    impact: Optional[str] = None
    remediation: Optional[str] = None
    tags: list[str] = []

class ContributeResponse(BaseModel):
    success: bool
    finding_id: str
    message: str
    trust_score: Optional[float] = None
    status: Literal["verified", "review"] = "review"

# ── Health ────────────────────────────────────────────────────────────────────
class ServiceHealth(BaseModel):
    mysql: str
    redis: str
    qdrant: str

class CodeSimilarityRequest(BaseModel):
    code: str
    language: Optional[str] = None
    filename: Optional[str] = None
    limit: int = 10

class CodeMatch(BaseModel):
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    title: str
    severity: str = "MEDIUM"
    cvss_score: Optional[float] = None
    source: str = "unknown"
    matched_code: str = ""
    similarity_score: float = 0.0
    tags: list[str] = []
    description: Optional[str] = None
    remediation: Optional[str] = None

class CodeSimilarityResponse(BaseModel):
    matches: list[CodeMatch]
    chunks_embedded: int = 0
    query: str = ""

class HealthResponse(BaseModel):
    status: Literal["ok", "degraded", "down"]
    version: str
    services: ServiceHealth
    rate_limit_remaining: Optional[int] = None

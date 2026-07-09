"""
CodeHunter FastAPI Backend
Production-ready: auth, rate limiting, RAG, report gen, community trust scoring.
pip install -r backend/requirements.txt
Environment: MYSQL_HOST/PORT/USER/PASSWORD/DATABASE, REDIS_URL, QDRANT_URL, LLM_API_KEY
"""
import os, json, time, hashlib, re
from typing import Optional

import redis as redis_lib
import mysql.connector
from fastapi import FastAPI, HTTPException, Depends, Request
from fastapi.middleware.cors import CORSMiddleware as CORS
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded
from contextlib import asynccontextmanager

from backend.auth import get_current_user, check_rate_limit, optional_user, TIER_LIMITS
from scanners import run_pipeline
from scanners.scope import parse_scope, enforce_scope
from scanners.canonical import Finding, SEVERITY_CVSS
from scanners.cvss_calc import calculate_cvss
from rag.code_similarity import find_code_similarities
from llm.local_engine import complete as llm_complete, generate_report_locally, plausibility_check_locally, USE_LOCAL
from scanners.epss_engine import enrich_finding, fetch_epss, fetch_epss_batch, EPSSResult
from backend.models import (
    AnalyzeRequest, AnalyzeResponse, FindingModel,
    RagQueryRequest, RagQueryResponse, RagResult,
    ReportRequest, ReportResponse,
    ContributeRequest, ContributeResponse,
    HealthResponse, ServiceHealth,
    CodeSimilarityRequest, CodeSimilarityResponse,
)
from pydantic import BaseModel

# ── Config ──────────────────────────────────────────────────────────────────
# ── CISA KEV CVE set (populated at startup) ───────────────
cisa_kev_cves: set = set()

limiter = Limiter(key_func=get_remote_address, default_limits=["100/minute"])
MYSQL_CONFIG = {
    k: os.environ.get(f"MYSQL_{k.upper()}")
    for k in ("host", "port", "user", "password", "database")
}
MYSQL_CONFIG["port"] = int(os.environ.get("MYSQL_PORT", 3306))
REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379")
QDRANT_URL = os.environ.get("QDRANT_URL", "http://localhost:6333")
LLM_API_KEY = os.environ.get("LLM_API_KEY", os.environ.get("OPENAI_API_KEY", ""))
LITELLM_BASE = os.environ.get("LITELLM_API_BASE", "https://api.litellm.net")
QDRANT_COLLECTION = os.environ.get("QDRANT_COLLECTION", "codehunter_vulns")
BGE_EMBED_URL = os.environ.get("BGE_EMBED_URL", "http://localhost:8080")

# ── DB helpers ─────────────────────────────────────────────────────────────
def get_db():
    kw = {k: v for k, v in MYSQL_CONFIG.items() if k != "database" and v}
    kw["database"] = MYSQL_CONFIG.get("database", "codehunter")
    return mysql.connector.connect(**kw)

def get_redis():
    return redis_lib.Redis.from_url(REDIS_URL, decode_responses=True)

def get_qdrant():
    import qdrant_client
    return qdrant_client.QdrantClient(url=QDRANT_URL)

# ── Embedding ─────────────────────────────────────────────────────────────
def get_embedding(text: str) -> Optional[list[float]]:
    try:
        import requests
        r = requests.post(
            f"{BGE_EMBED_URL}/embed",
            json={"text": text},
            timeout=15,
            headers={"Authorization": f"Bearer {os.environ.get('BGE_API_KEY','')}"} if os.environ.get("BGE_API_KEY") else {},
        )
        if r.status_code == 200:
            return r.json().get("embedding")
    except Exception:
        pass
    return None

# ── LLM ──────────────────────────────────────────────────────────────────
async def call_llm(prompt: str, model: str = "claude-3-5-sonnet") -> str:
    if not LLM_API_KEY:
        return _template_report(prompt)
    try:
        import requests
        r = requests.post(
            f"{LITELLM_BASE}/message",
            headers={"Authorization": f"Bearer {LLM_API_KEY}"},
            json={"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": 0.2},
            timeout=45,
        )
        r.raise_for_status()
        return r.json()["choices"][0]["message"]["content"]
    except Exception as e:
        print(f"[LLM] call failed: {e}")
        return _template_report(prompt)

def _template_report(prompt: str) -> str:
    lines = prompt.split("\n")
    kv = {}
    for line in lines:
        if ":" in line:
            kv[line.split(":", 1)[0].strip()] = line.split(":", 1)[1].strip()
    return f"""# {kv.get('Title', 'Vulnerability Report')}

## Summary
A **{kv.get('Severity', 'MEDIUM')}** severity issue was identified.

## Proof of Concept
```
{kv.get('Snippet', '// code not available')}
```

## Impact
{kv.get('Impact', 'An attacker could exploit this to...')}

## Remediation
{kv.get('Remediation', 'Apply appropriate controls.')}
"""

def _md_to_html(md: str) -> str:
    md = re.sub(r"^### (.+)$", r"<h3>\1</h3>", md, flags=re.MULTILINE)
    md = re.sub(r"^## (.+)$", r"<h2>\1</h2>", md, flags=re.MULTILINE)
    md = re.sub(r"^# (.+)$", r"<h1>\1</h1>", md, flags=re.MULTILINE)
    md = re.sub(r"\*\*(.+?)\*\*", r"<strong>\1</strong>", md)
    md = re.sub(r"`(.+?)`", r"<code>\1</code>", md, flags=re.DOTALL)
    return md

# ── RAG ─────────────────────────────────────────────────────────────────
def rag_query(query: str, limit: int = 10, lang: Optional[str] = None, min_sev: Optional[str] = None) -> list[dict]:
    vec = get_embedding(query)
    qdrant = get_qdrant()
    try:
        hits = qdrant.search(
            collection_name=QDRANT_COLLECTION,
            query_vector=vec or [0.0]*1024,
            query_filter=_build_filter(lang, min_sev),
            limit=limit,
            with_payload=True,
        )
    except Exception as e:
        print(f"[RAG] query failed: {e}")
        hits = []
    return [{**h.payload, "score": h.score} for h in hits]

def _build_filter(lang: Optional[str], min_sev: Optional[str]) -> Optional[dict]:
    must = []
    if lang:
        must.append({"key": "language", "match": {"value": lang}})
    if min_sev:
        sev_order = {"INFO": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        threshold = sev_order.get(min_sev, 0)
        # Qdrant can't do > comparison easily, so skip severity filter if needed
    return {"must": must} if must else None

# ── Trust Scoring ─────────────────────────────────────────────────────────
async def trust_score(finding: dict, user_id: str) -> tuple[float, str]:
    score = 0.3  # base
    if finding.get("cwe_id"):
        score += 0.2
    lang = (finding.get("language") or "").lower()
    if lang in {"javascript", "typescript", "python", "go", "java", "rust"}:
        score += 0.15
    if finding.get("title") and (finding.get("description") or finding.get("snippet")):
        score += 0.2
    try:
        db = get_db()
        cur = db.cursor(dictionary=True)
        cur.execute(
            "SELECT COUNT(*) cnt FROM findings WHERE user_id=%s AND is_verified=1",
            (user_id,)
        )
        row = cur.fetchone()
        cur.close(); db.close()
        if row and row["cnt"] >= 3:
            score += 0.15
    except Exception:
        pass
    status = "verified" if score >= 0.6 else "review"
    return min(score, 1.0), status

# ── Lifespan ─────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI):
    global cisa_kev_cves
    print("[CodeHunter] Starting...")
    # Populate CISA KEV set for exploitability check
    try:
        import json
        kev_path = os.environ.get("CISA_KEV_PATH", "/home/workspace/Skills/threat-intel/data/cisa_kev.json")
        cisa_kev_cves = set(json.load(open(kev_path)).keys())
        print(f"[EPSS] {len(cisa_kev_cves)} CVEs loaded from CISA KEV")
    except Exception:
        cisa_kev_cves = set()
        print("[EPSS] CISA KEV not available")
    try:
        db = get_db(); db.close()
        get_redis().ping()
        get_qdrant().get_collections()
        print("[CodeHunter] All services connected")
    except Exception as e:
        print(f"[CodeHunter] Startup warning: {e}")
    yield
    print("[CodeHunter] Shutting down...")

# ── App ─────────────────────────────────────────────────────────────────
app = FastAPI(title="CodeHunter API", version="0.2.0",
    description="Bug bounty intelligence — scanner pipeline + Code-RAG + community DB",
    lifespan=lifespan)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
app.add_middleware(CORS, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])

# ── Endpoints ────────────────────────────────────────────────────────────

@app.post("/code/similarities", response_model=CodeSimilarityResponse)
async def code_similarities(req: CodeSimilarityRequest, user: dict = Depends(get_current_user)):
    """Find vulnerability records with code similar to the submitted snippet.
    Uses BGE-M3 embeddings + hybrid search (vector × 0.6 + keyword × 0.4).
    """
    await check_rate_limit(user)
    from rag.code_chunker import CodeChunker
    chunker = CodeChunker(max_chunk=200)
    chunks = chunker.chunk(req.code, req.language or "unknown", req.filename or "code")
    matches = find_code_similarities(req.code, req.language, req.filename, req.limit)
    return CodeSimilarityResponse(
        matches=matches,
        chunks_embedded=len(chunks),
        query=chunks[0]["content"][:100] if chunks else req.code[:100],
    )




# ── Dashboard Endpoints ─────────────────────────────────────────────────────
class DashboardRequest(BaseModel):
    days: int = 30

class DashboardResponse(BaseModel):
    total_tracked: int
    critical_active: int
    exploited_count: int
    top_cwe: list[dict]
    risk_distribution: dict
    by_source: dict
    by_language: dict

class ResearcherStats(BaseModel):
    rank: int
    user_id: str
    score: float
    verified_count: int
    total_findings: int
    top_cwe: str
    tier: str

class ResearcherProfileResponse(BaseModel):
    user_id: str
    score: float
    tier: str
    total_findings: int
    verified_count: int
    top_cwes: list[dict]
    joined_at: str
    last_active: str

# Dashboard system — imported lazily to avoid hard deps
def _get_dashboard():
    from src.dashboard.threat_tracker import ThreatTracker
    return ThreatTracker()

def _get_leaderboard():
    from src.dashboard.leaderboard import ResearcherLeaderboard
    return ResearcherLeaderboard()

@app.get("/dashboard/metrics", response_model=DashboardResponse)
async def dashboard_metrics(user: dict = Depends(get_current_user)):
    """Real-time threat intelligence dashboard."""
    t = _get_dashboard()
    d = t.get_dashboard()
    return DashboardResponse(
        total_tracked=d.total_tracked,
        critical_active=d.critical_active,
        exploited_count=d.exploited_count,
        top_cwe=[{"cwe": c, "count": n} for c, n in d.top_cwe],
        risk_distribution=d.risk_distribution,
        by_source=d.by_source,
        by_language=d.by_language,
    )

@app.get("/dashboard/leaderboard")
async def leaderboard(limit: int = 20, user: dict = Depends(get_current_user)):
    """Researcher rankings by reputation score."""
    lb = _get_leaderboard()
    entries = lb.get_leaderboard(limit)
    return [ResearcherStats(
        rank=e.rank, user_id=e.user_id, score=e.score,
        verified_count=e.verified_count, total_findings=e.total_findings,
        top_cwe=e.top_cwe, tier=e.tier,
    ) for e in entries]

@app.get("/dashboard/profile/{user_id}", response_model=ResearcherProfileResponse)
async def researcher_profile(user_id: str, user: dict = Depends(get_current_user)):
    """Detailed profile for a specific researcher."""
    lb = _get_leaderboard()
    p = lb.get_profile(user_id)
    if not p:
        raise HTTPException(404, "Researcher not found")
    return ResearcherProfileResponse(
        user_id=p.user_id, score=p.reputation_score, tier=p.tier,
        total_findings=p.total_findings, verified_count=p.verified_findings,
        top_cwes=[{"cwe": c, "count": n} for c, n in p.top_cwes],
        joined_at=p.joined_at, last_active=p.last_active,
    )

@app.post("/dashboard/track")
async def track_cves(req: list[dict], user: dict = Depends(get_current_user)):
    """Bulk ingest CVEs into the threat tracker."""
    t = _get_dashboard()
    t.track_cves(req)
    return {"tracked": len(req)}

@app.get("/health", response_model=HealthResponse)
async def health(user: dict = Depends(get_current_user)):
    mysql_st = redis_st = qdrant_st = "unknown"
    try:
        db = get_db(); db.close(); mysql_st = "ok"
    except Exception as e:
        mysql_st = f"error: {e}"
    try:
        get_redis().ping(); redis_st = "ok"
    except Exception as e:
        redis_st = f"error: {e}"
    try:
        get_qdrant().get_collections(); qdrant_st = "ok"
    except Exception as e:
        qdrant_st = f"error: {e}"

    status = "ok" if all(s == "ok" for s in (mysql_st, redis_st, qdrant_st)) else "degraded"
    tier = user.get("tier", "free")
    limit = TIER_LIMITS.get(tier, 100)

    return HealthResponse(
        status=status,
        version="0.2.0",
        services=ServiceHealth(mysql=mysql_st, redis=redis_st, qdrant=qdrant_st),
        rate_limit_remaining=limit,  # simplified — real impl would count from Redis
    )

@app.post("/analyze", response_model=AnalyzeResponse)
async def analyze(req: AnalyzeRequest, user: dict = Depends(get_current_user)):
    await check_rate_limit(user)
    findings = run_pipeline(req.code, req.language, req.filename, req.use_scanners)

    # Deduplicate by scanner+cwe+line+snippet-hash
    seen, deduped = set(), []
    for f in findings:
        fp = f"{f.scanner_source}:{f.cwe_id}:{f.line_start}:{f.snippet[:40] if f.snippet else ''}"
        if fp not in seen:
            seen.add(fp); deduped.append(f)

    # Scope enforcement
    if req.scope_text:
        scope = parse_scope(req.scope_text)
        deduped = enforce_scope(deduped, scope)

    # CVSS scoring
    for f in deduped:
        if not f.cvss_score and f.cvss_vector:
            score, _, _ = calculate_cvss(f.cvss_vector)
            f.cvss_score = score
        elif not f.cvss_score:
            f.cvss_score = SEVERITY_CVSS.get(f.severity, 5.0)

    # EPSS enrichment — exploit likelihood from FIRST.org + CISA KEV
    enriched = []
    for f in deduped:
        fd = f.to_dict()
        fd_enriched = enrich_finding(fd, cisa_kev_cves)
        # Override fields with enriched data
        f.epss_score = fd_enriched.get('epss_score')
        f.epss_percentile = fd_enriched.get('epss_percentile')
        f.is_exploited = fd_enriched.get('is_exploited', False)
        f.risk_score = fd_enriched.get('risk_score')
        enriched.append(f)

    # Persist to MySQL
    suppressed = len(findings) - len(deduped)
    try:
        db = get_db()
        cur = db.cursor()
        for f in deduped:
            cur.execute("""
                INSERT INTO findings (id,user_id,scanner_source,raw_output,title,severity,
                   cvss_score,cvss_vector,cwe_id,language,file_path,line_start,line_end,
                   snippet,description,impact,remediation,confidence,is_verified,is_false_positive)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,0,0)
                ON DUPLICATE KEY UPDATE updated_at=NOW()
            """, f.to_db_tuple())
        db.commit(); cur.close(); db.close()
    except Exception as e:
        print(f"[DB] write failed: {e}")

    return AnalyzeResponse(
        findings=[FindingModel(**f.to_dict()) for f in deduped],
        scan_time_ms=0,
        scanners_run=req.use_scanners,
        suppressed_count=suppressed,
    )

@app.post("/rag/query", response_model=RagQueryResponse)
async def rag_query_ep(req: RagQueryRequest, user: dict = Depends(get_current_user)):
    await check_rate_limit(user)
    results = rag_query(req.query, req.limit, req.language, req.severity)
    return RagQueryResponse(
        results=[RagResult(**{**r, "tags": r.get("tags", [])}) for r in results],
        query=req.query,
        total=len(results),
    )

@app.post("/report/generate", response_model=ReportResponse)
async def generate_report(req: ReportRequest, user: dict = Depends(get_current_user)):
    await check_rate_limit(user)

    # Calculate CVSS if vector provided
    cvss_score = None
    if req.cvss_vector:
        cvss_score, severity, _ = calculate_cvss(req.cvss_vector)
    else:
        cvss_score = SEVERITY_CVSS.get(req.severity or "MEDIUM", 5.0)
        severity = req.severity or "MEDIUM"

    prompt = f"""You are a senior security researcher. Write a complete bug bounty report.
Title: {req.title or 'Vulnerability Detected'}
Severity: {req.severity or 'MEDIUM'}
Snippet: {req.snippet}
File: {req.file_path or 'unknown'}
Language: {req.language or 'unknown'}
CWE: {req.cwe_id or 'N/A'}  CVE: {req.cve_id or 'N/A'}
CVSS Vector: {req.cvss_vector or 'N/A'}
Impact: {req.impact or 'N/A'}
Remediation: {req.remediation or 'N/A'}
Include: Summary, Vulnerability Details, Proof of Concept, Impact, Remediation, References.
Output only the markdown report."""
    content = await llm_complete(prompt)
    return ReportResponse(markdown=content, html=_md_to_html(content), cvss_score=cvss_score, cvss_severity=severity)

@app.post("/community/contribute", response_model=ContributeResponse)
async def contribute(req: ContributeRequest, user: Optional[dict] = Depends(optional_user)):
    user_id = user["id"] if user else "anonymous"
    snippet_hash = f"{req.snippet[:50]}{time.time()}".encode()
    fid = f"cf-{hashlib.md5(snippet_hash, usedforsecurity=False).hexdigest()[:12]}"
    score, status = await trust_score(req.dict(), user_id)
    try:
        db = get_db()
        cur = db.cursor()
        cur.execute("""
            INSERT INTO community_findings
              (id,user_id,snippet,file_path,title,severity,cwe_id,cve_id,trust_score,status)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
            ON DUPLICATE KEY UPDATE updated_at=NOW()
        """, (fid, user_id, req.snippet, req.file_path, req.title, req.severity, req.cwe_id, req.cve_id, score, status))
        db.commit(); cur.close(); db.close()
    except Exception as e:
        raise HTTPException(500, f"Contribute failed: {e}")
    return ContributeResponse(
        success=True, finding_id=fid,
        message="Verified — added to community intel." if status == "verified" else "Submitted for review.",
        trust_score=round(score, 2), status=status,
    )

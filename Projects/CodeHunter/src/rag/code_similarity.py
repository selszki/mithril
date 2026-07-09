"""
Code-Similarity RAG — CodeHunter backend integration
Searches vulnerable code snippets from CVEs/GHSA/community by code similarity.
"""
import os
from typing import Optional

import qdrant_client
from pydantic import BaseModel

from scanners.cvss_calc import calculate_cvss
from scanners.canonical import SEVERITY_CVSS


# ── Config ──────────────────────────────────────────────────────────────────
QDRANT_URL = os.environ.get("QDRANT_URL", "http://localhost:6333")
QDRANT_COLLECTION = os.environ.get("QDRANT_COLLECTION", "codehunter_vulns")
CODE_COLLECTION = os.environ.get("CODE_COLLECTION", "codehunter_code")
BGE_EMBED_URL = os.environ.get("BGE_EMBED_URL", "http://localhost:8080")
BGE_API_KEY = os.environ.get("BGE_API_KEY", "")


# ── Models ────────────────────────────────────────────────────────────────────
class CodeSimilarityRequest(BaseModel):
    code: str
    language: Optional[str] = None
    filename: Optional[str] = None
    limit: int = 10


class CodeMatch(BaseModel):
    cve_id: Optional[str]
    cwe_id: Optional[str]
    title: str
    severity: str
    cvss_score: Optional[float]
    source: str
    matched_code: str
    similarity_score: float
    tags: list[str]
    description: Optional[str]
    remediation: Optional[str]


# ── Embedding ──────────────────────────────────────────────────────────────
def _embed(text: str) -> list[float]:
    """Get BGE-M3 embedding. Returns zero vector if service unavailable."""
    try:
        import requests
        r = requests.post(
            f"{BGE_EMBED_URL}/embed",
            json={"text": text},
            timeout=15,
            headers={"Authorization": f"Bearer {BGE_API_KEY}"} if BGE_API_KEY else {},
        )
        if r.status_code == 200:
            return r.json().get("embedding", [])
    except Exception:
        pass
    return [0.0] * 1024


def _keyword_score(text: str, query: str) -> float:
    """Simple BM25-style keyword overlap score (0.0–1.0)."""
    text_words = set(text.lower().split())
    query_words = set(query.lower().split())
    if not query_words:
        return 0.0
    overlap = len(text_words & query_words)
    return overlap / len(query_words)


def _hybrid_search(query_vec: list[float], query_text: str, limit: int,
                   lang: Optional[str] = None) -> list[dict]:
    """
    Hybrid search: vector similarity × 0.6 + keyword overlap × 0.4.
    Falls back to pure vector if Qdrant unavailable.
    """
    qdrant = qdrant_client.QdrantClient(url=QDRANT_URL)
    filter_cond = None
    if lang:
        filter_cond = {"must": [{"key": "language", "match": {"value": lang}}]}

    try:
        hits = qdrant.search(
            collection_name=CODE_COLLECTION,
            query_vector=query_vec,
            query_filter=filter_cond,
            limit=limit * 2,  # over-fetch for hybrid re-rank
            with_payload=True,
        )
    except Exception:
        hits = []

    results = []
    for h in hits:
        if not h.payload:
            continue
        payload = h.payload
        code_text = payload.get("code", "") or payload.get("description", "")
        kw_score = _keyword_score(code_text, query_text)
        # Hybrid: 60% vector, 40% keyword
        hybrid_score = 0.6 * h.score + 0.4 * kw_score
        results.append({**payload, "similarity_score": round(hybrid_score, 3)})

    results.sort(key=lambda x: x["similarity_score"], reverse=True)
    return results[:limit]


# ── Main search ──────────────────────────────────────────────────────────────
def find_code_similarities(code: str, language: Optional[str] = None,
                          filename: Optional[str] = None, limit: int = 10) -> list[CodeMatch]:
    """
    Find vulnerability records with code similar to the submitted snippet.
    Chunks the code, embeds it, runs hybrid search, returns ranked matches.
    """
    from rag.code_chunker import CodeChunker

    # 1. Chunk the submitted code
    chunker = CodeChunker(max_chunk=200)
    chunks = chunker.chunk(code, language or "unknown", filename or "code")

    if not chunks:
        return []

    # 2. Use the most significant chunk (largest) for embedding
    primary_chunk = max(chunks, key=lambda c: len(c.get("content", "")))
    embed_text = primary_chunk.code or code

    # 3. Embed + hybrid search
    query_vec = _embed(embed_text)
    results = _hybrid_search(query_vec, embed_text, limit, lang=language)

    # 4. Build response objects
    matches = []
    for r in results:
        sev = r.get("severity", "MEDIUM")
        cvss = r.get("cvss_score")
        if not cvss and r.get("cvss_vector"):
            cvss, _, _ = calculate_cvss(r["cvss_vector"])
        if not cvss:
            cvss = SEVERITY_CVSS.get(sev, 5.0)

        matches.append(CodeMatch(
            cve_id=r.get("cve_id"),
            cwe_id=r.get("cwe_id"),
            title=r.get("title", "Unknown vulnerability"),
            severity=sev,
            cvss_score=cvss,
            source=r.get("source", "unknown"),
            matched_code=r.get("code", "")[:200],
            similarity_score=r.get("similarity_score", 0.0),
            tags=r.get("tags", []),
            description=r.get("description"),
            remediation=r.get("remediation"),
        ))

    return matches

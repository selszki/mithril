#!/usr/bin/env python3
"""
Hybrid Search — CodeHunter Code-Similarity RAG
Provides unified search across text + code vector collections using Reciprocal Rank Fusion.
Supports filter pass-through for cwe_id, language, severity, source.

Architecture:
  - codehunter_vulns  (Qdrant): text embeddings from BGE-M3
  - codehunter_code   (Qdrant): code embeddings from UniXcoder

Search modes:
  - text:    Semantic query over vulnerability descriptions/titles
  - code:    Code similarity search (resnippet → similar CVE code patterns)
  - hybrid:  Fuse text + code results (RRF k=60)
  - both:    Parallel text + code, merged via RRF
"""

import os
from typing import Optional
from dataclasses import dataclass, field
from collections import defaultdict

from qdrant_client import QdrantClient
from qdrant_client.models import Filter, FieldCondition, MatchValue, MatchAny, Range

EMBED_DIM_TEXT = 1024  # BGE-M3
EMBED_DIM_CODE = 768   # UniXcoder

# ── Result types ─────────────────────────────────────────────────────────────────

@dataclass
class SearchHit:
    id: str
    score: float
    source: str               # text | code | fused
    collection: str           # which Qdrant collection
    payload: dict             # full record metadata
    code_chunk: Optional[dict] = None  # If from code collection

@dataclass
class CodeSimilarityResult:
    query_code: str
    hits: list[SearchHit]
    total: int
    text_hits: list[SearchHit]
    code_hits: list[SearchHit]
    fused_hits: list[SearchHit]
    filters_applied: dict

@dataclass
class HybridQuery:
    query_text: str = ""              # Natural language: "SQL injection in Flask"
    query_code: str = ""              # Code snippet for similarity
    language: Optional[str] = None     # Filter: python, javascript, etc.
    cwe_id: Optional[str] = None       # Filter: CWE-89
    severity: Optional[str] = None     # Filter: CRITICAL, HIGH
    source: Optional[str] = None       # Filter: nvd, ghsa, community
    limit: int = 10
    mode: str = "hybrid"              # text | code | hybrid | both
    min_score: float = 0.0
    collections: tuple[str, str] = ("codehunter_vulns", "codehunter_code")


class HybridSearcher:
    """
    Queries both Qdrant collections and fuses results via Reciprocal Rank Fusion.
    
    Reciprocal Rank Fusion (RRF):
      RRF_score(d) = Σ 1/(k + rank(d))
      k=60 is standard (cam be tuned: lower = more aggressive reranking)
    """

    RRF_K = 60  # Standard RRF smoothing parameter

    def __init__(self, qdrant_url: Optional[str] = None, timeout: int = 30):
        self.qdrant = QdrantClient(url=qdrant_url or os.environ.get("QDRANT_URL", "http://localhost:6333"))
        self.vulns_col = os.environ.get("QDRANT_COLLECTION", "codehunter_vulns")
        self.code_col = os.environ.get("QDRANT_CODE_COLLECTION", "codehunter_code")
        self._text_emb = None
        self._code_emb = None

    def _get_embedder(self):
        """Lazy-load embedder to avoid import overhead."""
        if self._text_emb is None:
            from embeddings import Embedder
            self._text_emb = Embedder()
        return self._text_emb

    # ── Public API ───────────────────────────────────────────────────────────────

    def search(self, query: HybridQuery) -> CodeSimilarityResult:
        """
        Unified search entry point.
        Returns text hits, code hits, and fused hits.
        """
        embedder = self._get_embedder()

        # Encode queries
        text_vec = None
        code_vec = None
        if query.query_text:
            text_vec = embedder.embed_text(query.query_text)
        if query.query_code:
            code_vec = embedder.embed_code(query.query_code, query.language or "")

        # Build Qdrant filter
        qdrant_filter = self._build_filter(query)

        # Execute searches in parallel
        text_hits, code_hits = [], []

        if text_vec and query.mode in ("text", "hybrid", "both"):
            text_hits = self._search_text(text_vec, query, qdrant_filter)
        if code_vec and query.mode in ("code", "hybrid", "both"):
            code_hits = self._search_code(code_vec, query, qdrant_filter)

        # Fuse results
        fused = self._reciprocal_rank_fusion(text_hits, code_hits)

        return CodeSimilarityResult(
            query_text=query.query_text,
            query_code=query.query_code,
            hits=fused[:query.limit],
            total=len(fused),
            text_hits=text_hits,
            code_hits=code_hits,
            fused_hits=fused[:query.limit],
            filters_applied={
                "language": query.language,
                "cwe_id": query.cwe_id,
                "severity": query.severity,
                "source": query.source,
            },
        )

    def search_code_similarity(self, code: str, language: str = "",
                             cwe_id: Optional[str] = None,
                             limit: int = 10) -> CodeSimilarityResult:
        """Convenience: code similarity search only."""
        return self.search(HybridQuery(
            query_code=code,
            language=language,
            cwe_id=cwe_id,
            limit=limit,
            mode="code",
        ))

    def search_similar_findings(self, finding_code: str, language: str = "",
                               limit: int = 10) -> CodeSimilarityResult:
        """
        Given a code snippet from a scanner finding,
        find semantically similar CVEs and community findings.
        This is the core "has this been found before?" operation.
        """
        return self.search(HybridQuery(
            query_code=finding_code,
            language=language,
            limit=limit,
            mode="both",
        ))

    def rag_query_with_code_context(self, query_text: str, code_snippet: str,
                                   language: str = "", limit: int = 10) -> CodeSimilarityResult:
        """
        Best of both worlds: semantic query with code context.
        Uses the code snippet to also trigger code similarity.
        Example: researcher selects SQL injection code and asks "has this been found?"
        """
        return self.search(HybridQuery(
            query_text=query_text,
            query_code=code_snippet,
            language=language,
            limit=limit,
            mode="both",
        ))

    # ── Internal search ─────────────────────────────────────────────────────────

    def _search_text(self, vec: list[float], query: HybridQuery,
                     qdrant_filter: Optional[Filter]) -> list[SearchHit]:
        """Search text/vulnerability collection."""
        try:
            hits = self.qdrant.search(
                collection_name=self.vulns_col,
                query_vector=vec,
                query_filter=qdrant_filter,
                limit=query.limit * 2,  # Over-fetch for fusion headroom
                score_threshold=query.min_score or None,
                with_payload=True,
            )
        except Exception:
            return []
        return [SearchHit(
            id=str(h.id),
            score=h.score,
            source="text",
            collection=self.vulns_col,
            payload=h.payload or {},
        ) for h in hits]

    def _search_code(self, vec: list[float], query: HybridQuery,
                    qdrant_filter: Optional[Filter]) -> list[SearchHit]:
        """Search code-similarity collection."""
        try:
            hits = self.qdrant.search(
                collection_name=self.code_col,
                query_vector=vec,
                query_filter=qdrant_filter,
                limit=query.limit * 2,
                score_threshold=query.min_score or None,
                with_payload=True,
            )
        except Exception:
            return []
        return [SearchHit(
            id=str(h.id),
            score=h.score,
            source="code",
            collection=self.code_col,
            payload=h.payload or {},
        ) for h in hits]

    def _reciprocal_rank_fusion(self, text_hits: list[SearchHit],
                                code_hits: list[SearchHit],
                                k: int = 60) -> list[SearchHit]:
        """
        Reciprocal Rank Fusion over two result lists.
        Returns deduplicated, merged results sorted by RRF score.
        k=60 is standard; lower = trust first list more (here: text wins ties).
        """
        scores: dict[str, tuple[float, SearchHit]] = defaultdict(lambda: (0.0, None))

        for rank, hit in enumerate(text_hits):
            rrf = 1.0 / (k + rank + 1)
            key = f"t:{hit.id}"
            scores[key] = (scores[key][0] + rrf * 0.6, hit)
            hit.source = "text"

        for rank, hit in enumerate(code_hits):
            rrf = 1.0 / (k + rank + 1)
            key = f"c:{hit.id}"
            scores[key] = (scores[key][0] + rrf * 0.4, hit)
            hit.source = "code"

        # Sort by RRF score descending
        fused = sorted(scores.values(), key=lambda x: x[0], reverse=True)
        return [hit for _, hit in fused]

    def _build_filter(self, query: HybridQuery) -> Optional[Filter]:
        """Build Qdrant filter from query constraints."""
        conditions = []

        if query.language:
            conditions.append(FieldCondition(
                key="language",
                match=MatchValue(value=query.language),
            ))
        if query.cwe_id:
            conditions.append(FieldCondition(
                key="cwe_id",
                match=MatchValue(value=query.cwe_id),
            ))
        if query.severity:
            conditions.append(FieldCondition(
                key="severity",
                match=MatchValue(value=query.severity),
            ))
        if query.source:
            conditions.append(FieldCondition(
                key="source",
                match=MatchValue(value=query.source),
            ))

        return Filter(must=conditions) if conditions else None


# ── CLI ─────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import json, sys

    qdrant_url = os.environ.get("QDRANT_URL", "http://localhost:6333")
    print(f"[*] Qdrant: {qdrant_url}")

    searcher = HybridSearcher(qdrant_url=qdrant_url)

    if len(sys.argv) > 1:
        mode = sys.argv[1]
        text = sys.argv[2] if len(sys.argv) > 2 else ""
        code = sys.argv[3] if len(sys.argv) > 3 else ""

        if mode == "--code":
            result = searcher.search_code_similarity(code, limit=5)
        elif mode == "--text":
            result = searcher.search(HybridQuery(query_text=text, mode="text", limit=5))
        elif mode == "--both":
            result = searcher.search(HybridQuery(query_text=text, query_code=code, mode="both", limit=5))
        else:
            print("Usage: hybrid_search.py [--text|--code|--both] [text_query] [code_snippet]")
            sys.exit(1)

        for hit in result.fused_hits[:5]:
            print(f"\n[{hit.source.upper()}] score={hit.score:.4f} | {hit.payload.get('cve_id','N/A')} | {hit.payload.get('title','')[:80]}")
            if hit.payload.get("description"):
                print(f"  {hit.payload['description'][:150]}...")

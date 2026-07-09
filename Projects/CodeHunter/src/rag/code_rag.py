#!/usr/bin/env python3
"""
Code-Similarity RAG — Qdrant collection setup for code embeddings.
Creates the codehunter_code collection for code-similarity search.

UniXcoder produces 768-dim embeddings.
Run once after starting Qdrant: python3 scripts/code_rag.py --setup
Then run ingestion: python3 scripts/code_rag.py --ingest-samples
"""

import os, json, hashlib
from datetime import datetime, timezone

QDRANT_URL = os.getenv("QDRANT_URL", "http://localhost:6333")
CODE_COLLECTION = os.getenv("QDRANT_CODE_COLLECTION", "codehunter_code")
TEXT_COLLECTION = os.getenv("QDRANT_COLLECTION", "codehunter_vulns")

EMBED_DIM_CODE = 768   # UniXcoder
EMBED_DIM_TEXT = 1024  # BGE-M3

def get_qdrant():
    from qdrant_client import QdrantClient
    return QdrantClient(url=QDRANT_URL)

def setup_code_collection(client=None):
    """Create the code-similarity collection."""
    if client is None:
        client = get_qdrant()
    
    if client.collection_exists(CODE_COLLECTION):
        print(f"[~] '{CODE_COLLECTION}' already exists")
        return

    client.create_collection(
        collection_name=CODE_COLLECTION,
        vectors_config={
            "code": {
                "size": EMBED_DIM_CODE,
                "distance": "Cosine",
            }
        },
    )
    print(f"[+] Created '{CODE_COLLECTION}' (UniXcoder, {EMBED_DIM_CODE}d)")

    # Payload indexes
    for field in ["cve_id", "cwe_id", "language", "source_type", "source", "severity", "is_vulnerable"]:
        try:
            client.create_payload_index(CODE_COLLECTION, field, "keyword")
            print(f"  [+] Indexed: {field}")
        except Exception as e:
            print(f"  [!] {field}: {e}")

def setup_text_collection(client=None):
    """Update text collection with proper BGE-M3 config."""
    if client is None:
        client = get_qdrant()
    
    if client.collection_exists(TEXT_COLLECTION):
        print(f"[~] '{TEXT_COLLECTION}' already exists")
        return

    client.create_collection(
        collection_name=TEXT_COLLECTION,
        vectors_config={
            "text": {
                "size": EMBED_DIM_TEXT,
                "distance": "Cosine",
            }
        },
    )
    print(f"[+] Created '{TEXT_COLLECTION}' (BGE-M3, {EMBED_DIM_TEXT}d)")

def ingest_code_chunk(client, chunk: dict, code_vec: list[float]):
    """Ingest a single code chunk into the code collection."""
    import hashlib, json
    from datetime import datetime, timezone
    
    chunk_id = chunk.get("chunk_id") or hashlib.sha256(
        chunk["code"].encode()).hexdigest()[:16]
    point = {
        "id": chunk_id,
        "vector": {"code": code_vec},
        "payload": {
            "chunk_id": chunk_id,
            "cve_id": chunk.get("cve_id"),
            "cwe_id": chunk.get("cwe_id"),
            "source_type": chunk.get("source_type"),  # cve | community | scanner | github
            "source": chunk.get("source"),
            "language": chunk.get("language"),
            "framework": chunk.get("framework"),
            "severity": chunk.get("severity"),
            "is_vulnerable": chunk.get("is_vulnerable", True),
            "code": chunk["code"][:2000],  # Store truncated code for display
            "full_code": chunk["code"],  # Full code for retrieval
            "context_before": chunk.get("context_before", "")[:300],
            "context_after": chunk.get("context_after", "")[:300],
            "repo": chunk.get("repo"),
            "commit_sha": chunk.get("commit_sha"),
            "source_url": chunk.get("source_url"),
            "title": chunk.get("title", ""),
            "description": chunk.get("description", ""),
            "trust_score": chunk.get("trust_score", 1.0),
            "created_at": chunk.get("created_at", datetime.now(timezone.utc).isoformat()),
        }
    }
    client.upsert(CODE_COLLECTION, points=[point])

def ingest_cve_with_code(cve_data: dict, patterns: list, embedder):
    """Ingest a CVEWithCode record with its extracted code patterns."""
    from .embeddings import Embedder
    if embedder is None:
        embedder = Embedder()
    client = get_qdrant()
    
    for pattern in patterns:
        code_vec = embedder.embed_code(pattern.get("code",""), pattern.get("language",""))
        chunk = {
            "cve_id": cve_data.get("cve_id"),
            "cwe_id": cve_data.get("cwe_id"),
            "source_type": "cve",
            "source": "ghsa",  # or nvd, osv
            "language": pattern.get("language"),
            "framework": pattern.get("framework"),
            "severity": cve_data.get("severity"),
            "is_vulnerable": pattern.get("is_vulnerable", True),
            "code": pattern.get("code",""),
            "context_before": "",
            "context_after": "",
            "repo": pattern.get("repo"),
            "commit_sha": pattern.get("commit_sha"),
            "source_url": pattern.get("source_url"),
            "title": cve_data.get("title",""),
            "description": cve_data.get("description",""),
            "trust_score": 1.0,
        }
        ingest_code_chunk(client, chunk, code_vec)
    print(f"  [+] Ingested {len(patterns)} code chunks for {cve_data.get('cve_id')}")

def search_code_similarity(client, code_vec: list, language: str = None,
                           cwe_id: str = None, limit: int = 10) -> list:
    """Find semantically similar code patterns."""
    from qdrant_client.models import Filter, FieldCondition, MatchValue
    
    must_clauses = []
    if language:
        must_clauses.append(FieldCondition(key="language", match=MatchValue(value=language)))
    if cwe_id:
        must_clauses.append(FieldCondition(key="cwe_id", match=MatchValue(value=cwe_id)))
    
    qfilter = Filter(must=must_clauses) if must_clauses else None
    
    results = client.search(
        collection_name=CODE_COLLECTION,
        query_vector=("code", code_vec),
        query_filter=qfilter,
        limit=limit,
        with_payload=True,
    )
    return results

if __name__ == "__main__":
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("--setup", action="store_true", help="Create Qdrant collections")
    ap.add_argument("--ingest-samples", action="store_true", help="Ingest sample data")
    ap.add_argument("--test", action="store_true", help="Test search")
    args = ap.parse_args()

    client = get_qdrant()

    if args.setup:
        print("[*] Setting up CodeHunter RAG collections...")
        setup_text_collection(client)
        setup_code_collection(client)
        print("[*] Done. Next: --ingest-samples or run n8n pipelines")

    if args.test:
        from embeddings import Embedder
        emb = Embedder()
        test_code = 'query = "SELECT * FROM users WHERE id=" + user_id'
        vec = emb.embed_code(test_code, "python")
        print(f"[*] Embedding: {len(vec)}d, sample={vec[:5]}")
        results = search_code_similarity(client, vec, language="python", limit=5)
        print(f"[*] Found {len(results)} results")
        for r in results:
            print(f"  [{r.score:.3f}] {r.payload.get('cve_id','N/A')} | {r.payload.get('code','')[:60]}")

#!/usr/bin/env python3
"""
RedFlag Reference Database — ChromaDB Vector Store
Stores and retrieves exemplary code patterns for code comparison.
"""
import os, sqlite3, json
from datetime import datetime, timezone
from typing import Optional
from dataclasses import dataclass
import uuid

import chromadb
from chromadb.config import Settings as ChromaSettings
from sentence_transformers import SentenceTransformer

from logging_config import get_logger
log = get_logger("codereview.chroma")

EMBED_MODEL = os.environ.get("REDFLAG_EMBED_MODEL", "all-MiniLM-L6-v2")
COLLECTION_NAME = "mithril_reference_patterns"


@dataclass
class ReferencePattern:
    id: str
    code: str
    language: str
    pattern_type: str  # security | architecture | pattern | idiom | performance
    source_repo: str
    source_file: str
    quality_score: float  # 0-100
    license: str
    description: str = ""


class ChromaStore:
    """
    ChromaDB-backed reference pattern store.
    Stores code embeddings alongside metadata.
    """

    def __init__(self, persist_dir: Optional[str] = None):
        self.persist_dir = persist_dir or os.environ.get(
            "REDFLAG_CHROMA_DIR", "/tmp/redflag_chroma"
        )
        os.makedirs(self.persist_dir, exist_ok=True)
        self._client = chromadb.Client(ChromaSettings(
            persist_directory=self.persist_dir,
            anonymized_telemetry=False,
        ))
        self._model = SentenceTransformer(EMBED_MODEL)
        self._ensure_collection()

    def _ensure_collection(self) -> None:
        try:
            self._client.get_collection(name=COLLECTION_NAME)
        except Exception:
            self._client.create_collection(
                name=COLLECTION_NAME,
                metadata={"description": "MITHRIL Reference Code Patterns"},
            )
        self._collection = self._client.get_collection(name=COLLECTION_NAME)

    @property
    def collection(self):
        return self._collection

    def _embed(self, texts: list[str]) -> list[list[float]]:
        """Embed texts using sentence-transformers."""
        embeddings = self._model.encode(texts, convert_to_numpy=True)
        return embeddings.tolist()

    def add_pattern(self, pattern: ReferencePattern) -> str:
        """Add a single reference pattern to the store."""
        pattern_id = pattern.id or str(uuid.uuid4())
        embedding = self._embed([pattern.code])[0]
        self._collection.add(
            ids=[pattern_id],
            embeddings=[embedding],
            documents=[pattern.code],
            metadatas=[{
                "language": pattern.language,
                "pattern_type": pattern.pattern_type,
                "source_repo": pattern.source_repo,
                "source_file": pattern.source_file,
                "quality_score": pattern.quality_score,
                "license": pattern.license,
                "description": pattern.description,
            }],
        )
        return pattern_id

    def add_patterns_batch(self, patterns: list[ReferencePattern]) -> list[str]:
        """Bulk add patterns."""
        if not patterns:
            return []
        ids, embeddings, documents, metadatas = [], [], [], []
        codes = [p.code for p in patterns]
        embeddings = self._embed(codes)
        for i, p in enumerate(patterns):
            pid = p.id or str(uuid.uuid4())
            ids.append(pid)
            documents.append(p.code)
            metadatas.append({
                "language": p.language,
                "pattern_type": p.pattern_type,
                "source_repo": p.source_repo,
                "source_file": p.source_file,
                "quality_score": p.quality_score,
                "license": p.license,
                "description": p.description,
            })
        self._collection.add(ids=ids, embeddings=embeddings, documents=documents, metadatas=metadatas)
        return ids

    def search(
        self,
        code: str,
        language: Optional[str] = None,
        pattern_type: Optional[str] = None,
        top_k: int = 5,
    ) -> list[dict]:
        """
        Retrieve the top-k most similar reference patterns to the given code.
        Optionally filter by language and/or pattern_type.
        """
        query_embedding = self._embed([code])[0]
        where_filter = {}
        if language:
            where_filter["language"] = language
        if pattern_type:
            where_filter["pattern_type"] = pattern_type

        results = self._collection.query(
            query_embeddings=[query_embedding],
            n_results=top_k,
            where=where_filter if where_filter else None,
        )

        patterns = []
        for i in range(len(results["ids"][0])):
            patterns.append({
                "id": results["ids"][0][i],
                "code": results["documents"][0][i],
                "distance": results["distances"][0][i] if "distances" in results else 0.0,
                "language": results["metadatas"][0][i]["language"],
                "pattern_type": results["metadatas"][0][i]["pattern_type"],
                "source_repo": results["metadatas"][0][i]["source_repo"],
                "source_file": results["metadatas"][0][i]["source_file"],
                "quality_score": results["metadatas"][0][i]["quality_score"],
                "license": results["metadatas"][0][i]["license"],
                "description": results["metadatas"][0][i].get("description", ""),
            })
        return patterns

    def get_stats(self) -> dict:
        """Get collection statistics."""
        try:
            total = self._collection.count()
        except Exception:
            total = 0

        by_language: dict[str, int] = {}
        by_type: dict[str, int] = {}
        total_quality = 0.0

        try:
            all_data = self._collection.get()
            for meta in (all_data.get("metadatas") or []):
                lang = meta.get("language", "unknown")
                ptype = meta.get("pattern_type", "unknown")
                by_language[lang] = by_language.get(lang, 0) + 1
                by_type[ptype] = by_type.get(ptype, 0) + 1
                total_quality += meta.get("quality_score", 0)
        except Exception:
            pass

        count = total or 1
        return {
            "total_patterns": total,
            "by_language": by_language,
            "by_pattern_type": by_type,
            "average_quality_score": round(total_quality / count, 2),
        }

    def reset(self) -> None:
        """Clear all patterns (use with caution)."""
        try:
            self._client.delete_collection(name=COLLECTION_NAME)
        except Exception:
            pass
        self._ensure_collection()

    def delete_pattern(self, pattern_id: str) -> bool:
        """Delete a specific pattern."""
        try:
            self._collection.delete(ids=[pattern_id])
            return True
        except Exception:
            return False


if __name__ == "__main__":
    store = ChromaStore()

    stats = store.get_stats()
    print(f"=== ChromaStore Stats ===")
    print(f"  Total patterns: {stats['total_patterns']}")
    print(f"  By language: {stats['by_language']}")
    print(f"  By type: {stats['by_pattern_type']}")

    # Smoke test search
    test_code = """
    def authenticate_user(username, password):
        query = f\"SELECT * FROM users WHERE username = '{username}'\"
        cursor.execute(query)
    """
    results = store.search(test_code, language="python", top_k=3)
    print(f"\n  Search returned {len(results)} results for test code")
    for r in results:
        print(f"    [{r['language']}] {r['pattern_type']} — similarity: {1 - r['distance']:.3f}")

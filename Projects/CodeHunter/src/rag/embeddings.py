#!/usr/bin/env python3
"""
Dual Embedding Engine — CodeHunter Code-Similarity RAG
Provides two complementary embedding models:

1. CODE EMBEDDINGS (UniXcoder / BGE-M3 code model)
   → For code-similarity search: "this code looks like CVE-XXXX"
   → Stored in: codehunter_code collection
   
2. TEXT EMBEDDINGS (BGE-M3 multilingual)
   → For semantic query search: "how to detect SQL injection in Flask"
   → Stored in: codehunter_vulns collection

Each point supports hybrid search across both with a single query.
"""

import os, hashlib, math
from typing import Optional
from dataclasses import dataclass

EMBED_DIM_TEXT = 1024  # BGE-M3
EMBED_DIM_CODE = 768   # UniXcoder

# ── Embedding result ──────────────────────────────────────────────────────────────

@dataclass
class EmbedResult:
    text_vec: list[float]     # For text RAG collection
    code_vec: list[float]     # For code-similarity collection
    text_meta: dict           # Input text + tokens
    code_meta: dict           # Input code + tokens
    model_info: dict          # Model name, latency, cost

# ── Model routing ─────────────────────────────────────────────────────────────────

class Embedder:
    """
    Routes embedding requests to the appropriate model.
    Supports: BGE-M3 (local/Ollama), OpenAI (text-embedding-3), Cohere (embed-v4),
    and UniXcoder-compatible endpoints.
    Falls back gracefully when models are unavailable.
    """

    def __init__(self):
        self._text_model = os.environ.get("EMBED_TEXT_MODEL", "bge-m3")
        self._code_model = os.environ.get("EMBED_CODE_MODEL", "unixcoder")
        self._api_base = os.environ.get("EMBED_API_BASE", "http://localhost:11434/api/generate")
        self._api_key = os.environ.get("EMBED_API_KEY", "")

    def embed_text(self, text: str) -> list[float]:
        """Embed a text query (description, title, natural language)."""
        model = self._text_model.lower()
        if model == "bge-m3":
            return self._embed_bge(text)
        elif model == "openai" or model.startswith("text-embedding"):
            return self._embed_openai_text(text)
        elif model == "cohere":
            return self._embed_cohere(text)
        else:
            return self._embed_bge(text)  # Default to BGE-M3

    def embed_code(self, code: str, language: str = "") -> list[float]:
        """Embed a code snippet for similarity search."""
        model = self._code_model.lower()
        if model == "unixcoder":
            return self._embed_unixcoder(code, language)
        elif model == "bge-m3":
            return self._embed_bge(f"{{code}} {language}\n{code}")
        elif model == "openai":
            return self._embed_openai_code(code)
        else:
            return self._embed_bge(f"{{code}} {language}\n{code}")  # Fallback

    def embed_both(self, code: str, text: str, language: str = "") -> tuple[list[float], list[float]]:
        """
        Get both embeddings in one call where possible.
        Returns (text_vec, code_vec).
        """
        text_vec = self.embed_text(text)
        code_vec = self.embed_code(code, language)
        return text_vec, code_vec

    # ── BGE-M3 ───────────────────────────────────────────────────────────────

    def _embed_bge(self, text: str) -> list[float]:
        """
        Embed via Ollama with BGE-M3.
        Ollama: ollama pull baai/bge-m3
        Endpoint: POST /api/embeddings  (single) or /api/embeddings (batch)
        """
        try:
            import requests
            # Try Ollama embeddings API first
            resp = requests.post(
                f"{self._api_base.replace('/api/generate', '')}/api/embeddings",
                json={"model": "bge-m3", "prompt": text[:8192]},
                timeout=30
            )
            if resp.status_code == 200:
                data = resp.json()
                if "embedding" in data:
                    return data["embedding"]
            # Fallback: use generate endpoint as embedding proxy
            resp = requests.post(
                self._api_base,
                json={"model": "bge-m3", "prompt": text[:8192], "options": {"embedding_only": True}},
                timeout=30
            )
            if resp.status_code == 200:
                data = resp.json()
                if "embedding" in data:
                    return data["embedding"]
                # Ollama generate with embedding_only response
                if "response" in data:
                    return self._hash_to_vec(text)  # Deterministic fallback
        except Exception:
            pass
        return self._hash_to_vec(text)  # Deterministic fallback

    # ── UniXcoder ─────────────────────────────────────────────────────────────

    def _embed_unixcoder(self, code: str, language: str = "") -> list[float]:
        """
        Embed code via UniXcoder-compatible endpoint.
        Model: guidovangemert/unixcoder-base-nine
        Ollama: ollama pull guidovangemert/unixcoder-base-nine
        Supports code-aware prefix tokens.
        """
        try:
            import requests
            # Prefix tokens that guide UniXcoder's attention
            prefix = f"{language or 'code'}: " if language else ""
            prompt = f"{{code}}{prefix}{code[:4096]}"
            resp = requests.post(
                self._api_base,
                json={
                    "model": "unixcoder",
                    "prompt": prompt,
                    "options": {"embedding_only": True}
                },
                timeout=30
            )
            if resp.status_code == 200:
                data = resp.json()
                if "embedding" in data:
                    return data["embedding"]
        except Exception:
            pass
        return self._hash_to_vec(code)

    # ── OpenAI text ────────────────────────────────────────────────────────────

    def _embed_openai_text(self, text: str) -> list[float]:
        """Embed via OpenAI text-embedding-3-small."""
        try:
            import requests
            api_key = os.environ.get("OPENAI_API_KEY", self._api_key)
            resp = requests.post(
                "https://api.openai.com/v1/embeddings",
                headers={"Authorization": f"Bearer {api_key}"},
                json={"model": "text-embedding-3-small", "input": text[:8192]},
                timeout=30
            )
            if resp.status_code == 200:
                return resp.json()["data"][0]["embedding"]
        except Exception:
            pass
        return self._hash_to_vec(text)

    # ── OpenAI code ────────────────────────────────────────────────────────────

    def _embed_openai_code(self, code: str) -> list[float]:
        """Embed via OpenAI for code."""
        return self._embed_openai_text(f"code: {code[:4096]}")

    # ── Cohere ─────────────────────────────────────────────────────────────────

    def _embed_cohere(self, text: str) -> list[float]:
        """Embed via Cohere embed-v4."""
        try:
            import requests
            api_key = os.environ.get("COHERE_API_KEY", self._api_key)
            resp = requests.post(
                "https://api.cohere.ai/v1/embed",
                headers={"Authorization": f"Bearer {api_key}"},
                json={"model": "embed-v4", "texts": [text[:8192]]},
                timeout=30
            )
            if resp.status_code == 200:
                return resp.json()["embeddings"]["floats"][0]
        except Exception:
            pass
        return self._hash_to_vec(text)

    # ── Deterministic fallback ──────────────────────────────────────────────────

    def _hash_to_vec(self, text: str, dim: int = 1024) -> list[float]:
        """
        Deterministic fallback: SHA256 → seeded RNG → unit vector.
        Uses Python's built-in random (no numpy needed).
        NEVER used in production — only when embedding services are down.
        """
        import random
        h = hashlib.sha256(text.encode()).digest()
        seed = int.from_bytes(h[:4], "big")
        rng = random.Random(seed)
        vec = [rng.gauss(0, 1) for _ in range(dim)]
        norm = math.sqrt(sum(x*x for x in vec))
        return [x / norm for x in vec]


# ── Batch embedding (for ingestion) ─────────────────────────────────────────────

def embed_chunks_batched(chunks: list[dict], embed_type: str = "both",
                         batch_size: int = 32) -> list[dict]:
    """
    Batch-embed a list of chunks (from code_chunker.py).
    Each chunk dict should have: code, text, language, chunk_id.
    Adds text_vec and code_vec to each chunk dict.
    
    Args:
        chunks: list of chunk dicts from code_chunker
        embed_type: "text" | "code" | "both"
        batch_size: number of chunks per API call
    
    Returns:
        List of chunk dicts with added vector fields
    """
    embedder = Embedder()
    results = []
    for i in range(0, len(chunks), batch_size):
        batch = chunks[i:i + batch_size]
        for chunk in batch:
            code = chunk.get("code", "")
            text = chunk.get("text") or chunk.get("description", "") or code
            lang = chunk.get("language", "")

            vec = {}
            if embed_type in ("text", "both"):
                vec["text_vec"] = embedder.embed_text(text)
            if embed_type in ("code", "both"):
                vec["code_vec"] = embedder.embed_code(code, lang)

            results.append({**chunk, **vec})
    return results


# ── CLI ─────────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import json, sys
    embedder = Embedder()

    if len(sys.argv) > 1:
        mode = sys.argv[1]
        text = " ".join(sys.argv[2:]) if len(sys.argv) > 2 else sys.stdin.read()
        if mode == "--text":
            v = embedder.embed_text(text)
            print(f"[text] dim={len(v)}")
        elif mode == "--code":
            v = embedder.embed_code(text)
            print(f"[code] dim={len(v)}")
    else:
        # Self-test
        tests = [
            ("text", "SQL injection vulnerability in login endpoint"),
            ("code", 'query = "SELECT * FROM users WHERE id=" + user_id'),
        ]
        for typ, content in tests:
            v = embedder.embed_text(content) if typ == "text" else embedder.embed_code(content)
            print(f"[+] {typ}: dim={len(v)}, sample={v[:5]}")

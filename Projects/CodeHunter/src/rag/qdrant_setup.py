#!/usr/bin/env python3
"""
Qdrant Collection Setup — CodeHunter RAG
Creates the hybrid RAG collection with BGE-M3 embeddings.
Run once: python3 scripts/qdrant_setup.py
"""

import os, json

QDRANT_URL = os.getenv("QDRANT_URL", "http://localhost:6333")
COLLECTION_NAME = "codehunter_vulns"

# Collection config derived from CodeHunter Technical Brief §5
COLLECTION_CONFIG = {
    "vectors": {
        "size": 1024,          # BGE-M3 embedding dimension
        "distance": "Cosine",
    },
    "稀疏向量": {              # For BM25 sparse retrieval
        "size": 1024,
        "index": {"type": "BM25"},
    },
    "quantization": {
        "scalar": {"type": "int8", "quantile": 0.99}
    }
}
# Note: Qdrant native hybrid support requires 1.7+ with named vectors
# For full hybrid: use two collections (dense + sparse) or 
# enable multivector via "multiple_vectors" config

# Chunking strategy (§5.4)
CHUNKING_RULES = {
    "cve_ghsa": {"strategy": "whole_record", "max_chunk": 0},
    "cwe": {"strategy": "paragraph", "max_chunk": 500},
    "nuclei_template": {"strategy": "single", "max_chunk": 0},
    "community_finding": {"strategy": "single", "max_chunk": 0},
    "blog_writeup": {"strategy": "late", "max_chunk": 1000},
}

# Schema for the payload (what gets stored with each vector)
PAYLOAD_SCHEMA = {
    "cve_id": "string",
    "cwe_id": "string",
    "title": "string",
    "description": "string",
    "severity": "string",
    "cvss_score": "float",
    "cvss_vector": "string",
    "source": "string",          # nvd | ghsa | osv | cisa_kev | community
    "language": "string",
    "framework": "string",
    "tags": "string[]",
    "file_path_pattern": "string",
    "in_scope": "bool",
    "trust_score": "float",
    "contributor_id": "string",
    "created_at": "datetime",
}

def create_collection(client, name=COLLECTION_NAME):
    """Create the CodeHunter vulnerabilities collection."""
    from qdrant_client import QdrantClient
    
    if client.collection_exists(name):
        print(f"[~] Collection '{name}' already exists — skipping")
        return
    
    client.create_collection(
        collection_name=name,
        vectors_config={
            "size": 1024,
            "distance": "Cosine",
        }
    )
    # Add sparse vector for BM25 hybrid (Qdrant 1.7+)
    try:
        client.create_sparse_vector(
            collection_name=name,
            sparse_vectors_config={
                "sparse": {
                    "index": {"type": "BM25", "on": "description"}
                }
            }
        )
    except Exception as e:
        print(f"[!] Sparse vector not supported (Qdrant < 1.7): {e}")
    
    print(f"[+] Collection '{name}' created")

def setup_index(client, name=COLLECTION_NAME):
    """Create payload indexes for filtering."""
    indexes = ["cve_id", "cwe_id", "severity", "source", "language", "trust_score"]
    for field in indexes:
        try:
            client.create_payload_index(collection_name=name, field_name=field, field_schema="keyword")
            print(f"  [+] Indexed: {field}")
        except Exception as e:
            print(f"  [!] Index {field}: {e}")

def ingest_sample(client, name=COLLECTION_NAME):
    """Ingest a sample CVE into the collection for testing."""
    sample = {
        "id": 1,
        "vector": [0.0] * 1024,  # Placeholder — replace with BGE-M3 embedding
        "payload": {
            "cve_id": "CVE-2024-1234",
            "cwe_id": "CWE-89",
            "title": "SQL Injection in user input",
            "description": "SQL injection via unsanitized user input in login endpoint.",
            "severity": "CRITICAL",
            "cvss_score": 9.8,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "source": "nvd",
            "language": "python",
            "framework": "flask",
            "tags": ["sql-injection", "owasp"],
            "in_scope": True,
            "trust_score": 1.0,
            "created_at": "2024-01-01T00:00:00Z",
        }
    }
    client.upsert(collection_name=name, points=[sample])
    print(f"[+] Sample CVE ingested")

def main():
    try:
        from qdrant_client import QdrantClient
    except ImportError:
        print("[!] qdrant-client not installed: pip install qdrant-client")
        return
    
    client = QdrantClient(url=QDRANT_URL)
    
    print(f"[*] Connecting to Qdrant at {QDRANT_URL}")
    try:
        client.get_collections()
    except Exception as e:
        print(f"[!] Cannot reach Qdrant: {e}")
        print(f"[!] Start Qdrant: docker run -p 6333:6333 -p 6334:6334 qdrant/qdrant")
        return
    
    create_collection(client)
    setup_index(client)
    
    if os.getenv("INGEST_SAMPLE", "false").lower() == "true":
        ingest_sample(client)
    
    print(f"[*] Qdrant collection '{COLLECTION_NAME}' ready")
    print(f"[*] Next: Run n8n pipelines to ingest NVD, GHSA, OSV, CISA KEV feeds")

if __name__ == "__main__":
    main()
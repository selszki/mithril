#!/usr/bin/env python3
"""
CodeHunter n8n Ingest Hook
Receives normalized vulnerability records from n8n workflows and writes them to Qdrant + MySQL.
This endpoint is called by n8n after fetching feeds from NVD, GHSA, OSV, CISA KEV, Nuclei.
Usage: POST /ingest with JSON body
Env: QDRANT_URL, MYSQL_HOST, MYSQL_USER, MYSQL_PASSWORD, MYSQL_DATABASE
"""

import os, json, hashlib
from datetime import datetime, timezone
from typing import Optional

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, ValidationError
from qdrant_client import QdrantClient
import pymysql

app = FastAPI(title="CodeHunter Ingest Hook", version="0.1.0")

# ── Config ──────────────────────────────────────────────────────────────────
QDRANT_URL = os.getenv("QDRANT_URL", "http://localhost:6333")
QDRANT_COLLECTION = os.getenv("QDRANT_COLLECTION", "codehunter_vulns")
BGE_API_URL = os.getenv("BGE_API_URL", "http://localhost:8080")
BGE_API_KEY = os.getenv("BGE_API_KEY", "")

# ── DB ─────────────────────────────────────────────────────────────────────
def get_db():
    return pymysql.connect(
        host=os.getenv("MYSQL_HOST", "localhost"),
        user=os.getenv("MYSQL_USER", "root"),
        password=os.getenv("MYSQL_PASSWORD", ""),
        database=os.getenv("MYSQL_DATABASE", "codehunter"),
        charset="utf8mb4",
        cursorclass=pymysql.cursors.DictCursor
    )

# ── Embedding ──────────────────────────────────────────────────────────────
def get_embedding(text: str) -> Optional[list[float]]:
    """Get BGE-M3 embedding for a text. Returns None if service unavailable."""
    try:
        import requests
        resp = requests.post(
            f"{BGE_API_URL}/embed",
            headers={"Authorization": f"Bearer {BGE_API_KEY}"} if BGE_API_KEY else {},
            json={"text": text, "model": "bge-m3"},
            timeout=30
        )
        if resp.status_code == 200:
            return resp.json().get("embedding")
    except Exception:
        pass
    return None

# ── Models ─────────────────────────────────────────────────────────────────
class IngestRecord(BaseModel):
    source: str              # nvd | ghsa | osv | cisa_kev | nuclei | epss | community
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    title: str
    description: str
    severity: str = "MEDIUM"
    cvss_score: Optional[float] = None
    cvss_vector: Optional[str] = None
    language: Optional[str] = None
    framework: Optional[str] = None
    tags: list[str] = []
    file_path_pattern: Optional[str] = None
    in_scope: bool = True
    trust_score: float = 1.0
    contributor_id: Optional[str] = None
    # EPSS — Exploit Prediction Scoring System (FIRST.org)
    epss_score: Optional[float] = None        # 0.0-1.0, probability of exploitation
    epss_percentile: Optional[float] = None  # 0.0-1.0, percentile rank
    raw_data: dict = {}

# ── Routes ─────────────────────────────────────────────────────────────────

@app.post("/ingest")
async def ingest(records: list[IngestRecord]):
    """
    Bulk ingest records from n8n pipelines.
    Writes to Qdrant (vector DB) + MySQL (metadata store).
    """
    if len(records) > 500:
        raise HTTPException(400, "Max 500 records per request")

    qdrant = QdrantClient(url=QDRANT_URL)
    db = get_db()
    ingested = 0
    errors = []

    for rec in records:
        try:
            # Build searchable text for embedding
            embed_text = f"{rec.title} {rec.description} {rec.cwe_id or ''} {rec.tags}"
            vector = get_embedding(embed_text)

            # Qdrant upsert
            point_id = hashlib.sha256(f"{rec.source}:{rec.cve_id or rec.title}".encode()).hexdigest()[:16]
            point = {
                "id": point_id,
                "payload": {
                    "source": rec.source,
                    "cve_id": rec.cve_id,
                    "cwe_id": rec.cwe_id,
                    "title": rec.title,
                    "description": rec.description,
                    "severity": rec.severity,
                    "cvss_score": rec.cvss_score,
                    "cvss_vector": rec.cvss_vector,
                    "language": rec.language,
                    "framework": rec.framework,
                    "tags": rec.tags,
                    "file_path_pattern": rec.file_path_pattern,
                    "in_scope": rec.in_scope,
                    "trust_score": rec.trust_score,
                    "contributor_id": rec.contributor_id,
                    "epss_score": rec.epss_score,
                    "epss_percentile": rec.epss_percentile,
                    "created_at": datetime.now(timezone.utc).isoformat(),
                }
            }
            if vector:
                point["vector"] = vector

            qdrant.upsert(collection_name=QDRANT_COLLECTION, points=[point])

            # MySQL upsert (skip duplicates)
            with db.cursor() as cur:
                cur.execute("""
                    INSERT INTO findings (id, source, cve_id, cwe_id, title, description,
                        severity, cvss_score, cvss_vector, language, framework, tags,
                        file_path_pattern, in_scope, trust_score, raw_output, created_at)
                    VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
                    ON DUPLICATE KEY UPDATE updated_at=NOW()
                """, (point_id, rec.source, rec.cve_id, rec.cwe_id, rec.title, rec.description,
                      rec.severity, rec.cvss_score, rec.cvss_vector, rec.language, rec.framework,
                      json.dumps(rec.tags), rec.file_path_pattern, rec.in_scope, rec.trust_score,
                      json.dumps(rec.raw_data), datetime.now(timezone.utc)))
            db.commit()
            ingested += 1

        except Exception as e:
            errors.append({"record": str(rec.title[:50]), "error": str(e)})

    db.close()
    return {"ingested": ingested, "failed": len(errors), "errors": errors}

@app.get("/health")
async def health():
    return {"status": "ok", "service": "ingest-hook"}

@app.get("/")
async def root():
    return {"service": "CodeHunter Ingest Hook", "version": "0.1.0"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.getenv("PORT", "8001")))
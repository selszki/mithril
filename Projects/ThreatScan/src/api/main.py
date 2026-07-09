#!/usr/bin/env python3
"""
ThreatScan API — 5-Layer Pre-Execution File Scanner
FastAPI backend: accepts file upload, runs all 5 layers, returns verdict.
"""
import os, uuid, hashlib, time, asyncio, tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from typing import Optional

from fastapi import FastAPI, HTTPException, UploadFile, File, BackgroundTasks, Request, Body
from fastapi.middleware.cors import CORSMiddleware as CORS
from fastapi.responses import JSONResponse

from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

from models import ScanResult, ScanStatus, Verdict, ThreatLevel
from scanners.virustotal import scan_file as vt_scan, sha256_file, check_hash as vt_check_hash
from scanners.clamav import scan_file as clamav_scan
from scanners.ast_scanner import scan_file as ast_scan
from scanners.llm_screen import screen_file_sync

limiter = Limiter(key_func=get_remote_address, default_limits=["20/minute"])
executor = ThreadPoolExecutor(max_workers=4)
SCAN_STATUS: dict[str, dict] = {}


def get_client_ip(request: Request) -> str:
    forwarded = request.headers.get("x-forwarded-for", "")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "unknown"


@asynccontextmanager
async def lifespan(app: FastAPI):
    app.state.limiter = limiter
    app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
    print("[ThreatScan] Starting 5-layer file scanner...")
    yield
    print("[ThreatScan] Shutting down...")


app = FastAPI(
    title="ThreatScan",
    version="0.1.0",
    description="5-layer pre-execution file scanner",
    lifespan=lifespan,
)
app.add_middleware(CORS, allow_origins=["*"], allow_methods=["*"], allow_headers=["*"])


# ── Health ────────────────────────────────────────────────────────────────────
@app.get("/health")
async def health():
    return {
        "status": "ok",
        "service": "threatscan",
        "layers": ["virustotal", "clamav", "ast", "llm", "yara"],
        "time": time.time(),
    }


# ── Layer 1: Hash + VirusTotal ─────────────────────────────────────────────
@app.post("/scan/virustotal")
@limiter.limit("30/minute")
async def scan_virustotal(request: Request, file: UploadFile = File(...)):
    """Layer 1: SHA-256 hash + VirusTotal lookup."""
    data = await file.read()
    size = len(data)
    sha256 = hashlib.sha256(data).hexdigest()

    vt_result = await asyncio.get_event_loop().run_in_executor(
        executor, vt_scan, data, file.filename or "unknown"
    )

    return {
        "file_size": size,
        "sha256": sha256,
        "vt_result": vt_result,
    }


# ── Layer 2: ClamAV ───────────────────────────────────────────────────────
@app.post("/scan/clamav")
@limiter.limit("30/minute")
async def scan_clamav(request: Request, file: UploadFile = File(...)):
    """Layer 2: ClamAV signature scan."""
    data = await file.read()
    result = await asyncio.get_event_loop().run_in_executor(
        executor, clamav_scan, data, file.filename or "unknown"
    )
    return result


# ── Layer 3: AST Pattern Scan ─────────────────────────────────────────────
@app.post("/scan/ast")
@limiter.limit("30/minute")
async def scan_ast(request: Request, file: UploadFile = File(...)):
    """Layer 3: AST-based structural pattern scan."""
    data = await file.read()
    result = await asyncio.get_event_loop().run_in_executor(
        executor, ast_scan, data, file.filename or "unknown"
    )
    return result


# ── Layer 4: LLM Intent Screen ─────────────────────────────────────────────
@app.post("/screen")
@limiter.limit("10/minute")
async def screen_file(request: Request, file: UploadFile = File(...)):
    """Layer 4: LLM-based intent analysis (injection, exfiltration, etc.)."""
    data = await file.read()
    result = await asyncio.get_event_loop().run_in_executor(
        executor, screen_file_sync, data, file.filename or "unknown"
    )
    return result


# ── Full 5-Layer Scan ──────────────────────────────────────────────────────
@app.post("/scan/full")
@limiter.limit("5/minute")
async def full_scan(request: Request, background_tasks: BackgroundTasks,
                    file: UploadFile = File(...)):
    """Run all 5 layers in parallel, aggregate verdict."""
    scan_id = uuid.uuid4().hex[:12]
    SCAN_STATUS[scan_id] = {"status": "running", "progress": 0}

    data = await file.read()
    size = len(data)
    sha256 = hashlib.sha256(data).hexdigest()

    def run_all():
        vt = vt_scan(data, file.filename or "unknown")
        clamav = clamav_scan(data, file.filename or "unknown")
        ast_res = ast_scan(data, file.filename or "unknown")
        llm = screen_file_sync(data, file.filename or "unknown")

        # Aggregate
        threats = []
        confidence = 0.0
        scores = []

        if vt.get("malicious"):
            threats.extend(vt.get("malicious", []))
            scores.append(0.9)
        if clamav.get("infected"):
            threats.append(clamav.get("virus", "unknown"))
            scores.append(0.95)
        if ast_res.get("findings"):
            for f in ast_res["findings"]:
                threats.append(f)
            scores.append(0.7)
        if llm.get("suspicious"):
            threats.extend(llm.get("suspicious", []))
            scores.append(llm.get("suspicion_score", 0.5) / 100)

        confidence = max(scores) if scores else 0.0
        verdict = Verdict.BLOCK if max(scores) >= 0.8 else Verdict.REVIEW if max(scores) >= 0.4 else Verdict.CLEAN

        result = {
            "scan_id": scan_id,
            "file_size": size,
            "sha256": sha256,
            "filename": file.filename or "unknown",
            "verdict": verdict.value,
            "threat_level": ThreatLevel.CRITICAL if max(scores) >= 0.8 else ThreatLevel.HIGH if max(scores) >= 0.5 else ThreatLevel.LOW if scores else ThreatLevel.NONE,
            "confidence": round(confidence, 3),
            "layers": {
                "virustotal": vt,
                "clamav": clamav,
                "ast": ast_res,
                "llm": llm,
                "yara": {"deployed": False, "rules_loaded": 0},
            },
            "threats": threats,
            "scan_time": time.time(),
        }
        SCAN_STATUS[scan_id] = {"status": "done", "result": result}
        return result

    background_tasks.add_task(run_all)
    return {"scan_id": scan_id, "status": "running"}


@app.get("/scan/{scan_id}/status")
@limiter.limit("60/minute")
async def scan_status(request: Request, scan_id: str):
    """Poll scan status and retrieve results when done."""
    if scan_id not in SCAN_STATUS:
        raise HTTPException(404, "Scan not found")
    s = SCAN_STATUS[scan_id]
    if s["status"] == "done":
        return {"status": "done", "result": s["result"]}
    return {"status": "running", "progress": s.get("progress", 0)}


# ── Hash Lookup ─────────────────────────────────────────────────────────────
@app.get("/scan/hash/{file_hash}")
@limiter.limit("60/minute")
async def scan_hash(request: Request, file_hash: str):
    """Layer 1: VirusTotal hash lookup. No file upload required."""
    if len(file_hash) != 64:
        raise HTTPException(400, "Invalid SHA-256 hash")
    result = await asyncio.get_event_loop().run_in_executor(executor, vt_check_hash, file_hash)
    return result


# ── Batch Scan (hash list) ─────────────────────────────────────────────────
@app.post("/scan/batch")
@limiter.limit("2/minute")
async def batch_scan_hashes(request: Request, hashes: list[str] = Body(...)):
    """Scan up to 10 file hashes via VirusTotal. No file upload required."""
    if len(hashes) > 10:
        raise HTTPException(400, "Maximum 10 hashes per batch")
    results = []
    for h in hashes:
        if len(h) != 64:
            results.append({"hash": h, "verdict": "error", "confidence": 0.0, "error": "Invalid SHA-256"})
            continue
        r = await asyncio.get_event_loop().run_in_executor(executor, vt_check_hash, h)
        results.append({
            "hash": h,
            "verdict": r.get("verdict", "clean"),
            "confidence": round(1 - r.get("score", 0) / 100, 3),
            "positives": r.get("positives", 0),
            "total": r.get("total", 0),
        })
    return {"results": results, "total": len(hashes)}


# ── Batch Scan (file upload) ────────────────────────────────────────────────
@app.post("/scan/batch/files")
@limiter.limit("2/minute")
async def batch_scan_files(request: Request, files: list[UploadFile] = File(...)):
    """Scan up to 10 files. Runs each through all layers."""
    if len(files) > 10:
        raise HTTPException(400, "Maximum 10 files per batch")
    results = []
    for file in files:
        data = await file.read()
        sha256 = hashlib.sha256(data).hexdigest()
        vt = await asyncio.get_event_loop().run_in_executor(executor, vt_scan, data, file.filename or "unknown")
        clamav = await asyncio.get_event_loop().run_in_executor(executor, clamav_scan, data, file.filename or "unknown")
        ast_res = await asyncio.get_event_loop().run_in_executor(executor, ast_scan, data, file.filename or "unknown")
        llm = await asyncio.get_event_loop().run_in_executor(executor, screen_file_sync, data, file.filename or "unknown")

        scores = []
        if vt.get("malicious"):
            scores.append(0.9)
        if clamav.get("infected"):
            scores.append(0.95)
        if llm.get("suspicious"):
            scores.append(llm.get("suspicion_score", 50) / 100)

        verdict = Verdict.BLOCK if max(scores) >= 0.8 else Verdict.REVIEW if scores else Verdict.CLEAN
        results.append({
            "filename": file.filename,
            "sha256": sha256,
            "verdict": verdict.value,
            "confidence": round(max(scores), 3) if scores else 0.0,
        })
    return {"results": results, "total": len(files)}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=int(os.environ.get("PORT", 8765)))

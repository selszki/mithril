# ForgeBench API — FastAPI server for scan jobs
"""
REST API for ForgeBench scan jobs.
POST /scan — start a scan
GET /scan/{job_id}/status — poll status
GET /scan/{job_id}/report — full report
GET /scan/{job_id}/report/summary — quick summary
GET /health — health check
"""

from __future__ import annotations

import os
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from .models import (
    AntiPatternFinding,
    CategoryScore,
    HealthResponse,
    JobStatus,
    ScanRequest,
    ScanResponse,
    ScanResult,
    ScanSummary,
)

app = FastAPI(title="ForgeBench API", version="1.0.0")

# CORS — env-driven, allowlist-only (no wildcards)
_allowed_origins_raw = os.environ.get("FORGEBENCH_ALLOWED_ORIGINS", "")
_allowed_origins = (
    [o.strip() for o in _allowed_origins_raw.split(",") if o.strip()]
    if _allowed_origins_raw
    else ["http://localhost:3000", "http://localhost:5173", "http://127.0.0.1:3000", "http://127.0.0.1:5173"]
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=_allowed_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"],
    allow_headers=["Authorization", "Content-Type", "X-API-Key", "X-Requested-With"],
    max_age=600,
)

# In-memory job store (replace with Redis/DB in production)
_jobs: dict[str, dict] = {}
_results: dict[str, ScanResult] = {}


@app.get("/health", response_model=HealthResponse)
async def health():
    """Health check endpoint."""
    return HealthResponse(
        status="ok",
        version="1.0.0",
        jobs_in_queue=sum(1 for j in _jobs.values() if j["status"] == "queued"),
    )


@app.post("/scan", response_model=ScanResponse, status_code=202)
async def create_scan(req: ScanRequest):
    """Start a new scan job."""
    job_id = str(uuid.uuid4())
    now = datetime.now(timezone.utc)

    _jobs[job_id] = {
        "job_id": job_id,
        "status": "queued",
        "progress": 0,
        "created_at": now,
        "started_at": None,
        "completed_at": None,
        "request": req.model_dump(),
        "error_message": None,
    }

    # Kick off async scan in background
    import asyncio
    asyncio.create_task(_run_scan(job_id, req))

    return ScanResponse(job_id=job_id, status="queued", created_at=now)


@app.get("/scan/{job_id}/status", response_model=JobStatus)
async def get_status(job_id: str):
    """Get scan job status."""
    if job_id not in _jobs:
        raise HTTPException(status_code=404, detail="Job not found")
    job = _jobs[job_id]
    return JobStatus(
        job_id=job_id,
        status=job["status"],
        progress=job["progress"],
        created_at=job["created_at"],
        started_at=job.get("started_at"),
        completed_at=job.get("completed_at"),
        error_message=job.get("error_message"),
    )


@app.get("/scan/{job_id}/report")
async def get_report(job_id: str):
    """Get full scan report."""
    if job_id not in _jobs:
        raise HTTPException(status_code=404, detail="Job not found")
    job = _jobs[job_id]
    if job["status"] == "queued" or job["status"] == "running":
        raise HTTPException(status_code=202, detail="Scan not yet complete")
    if job["status"] == "failed":
        raise HTTPException(status_code=500, detail=job.get("error_message", "Scan failed"))

    result = _results.get(job_id)
    if not result:
        raise HTTPException(status_code=404, detail="Report not found")

    req_format = job["request"].get("format", "summary")
    if req_format == "json":
        return result.model_dump()
    return JSONResponse(content=result.model_dump())


@app.get("/scan/{job_id}/report/summary")
async def get_summary(job_id: str):
    """Get quick scan summary."""
    if job_id not in _jobs:
        raise HTTPException(status_code=404, detail="Job not found")
    job = _jobs[job_id]
    if job["status"] != "completed":
        raise HTTPException(status_code=202, detail="Scan not yet complete")

    result = _results.get(job_id)
    if not result:
        raise HTTPException(status_code=404, detail="Report not found")

    return {
        "job_id": job_id,
        "overall_score": result.overall_score,
        "grade": result.grade,
        "total_findings": result.summary.total_findings,
        "by_severity": result.summary.by_severity,
        "by_category": result.summary.by_category,
        "ai_specific_count": result.summary.ai_specific_count,
        "files_scanned": result.summary.files_scanned,
    }


async def _run_scan(job_id: str, req: ScanRequest):
    """Background scan task."""
    import time
    job = _jobs[job_id]
    job["status"] = "running"
    job["started_at"] = datetime.now(timezone.utc)

    try:
        from ..scanner.file_scanner import DirectoryScanner
        from ..scanner.detectors.python_detector import PythonDetector
        from ..scanner.detectors.generic_detector import GenericDetector
        from ..scorer.scorer import score_findings

        scanner = DirectoryScanner(
            extensions=set(req.extensions) if req.extensions else None,
            exclude_patterns=set(req.exclude_patterns) if req.exclude_patterns else None,
        )

        detectors = [PythonDetector(), GenericDetector()]

        all_findings: list[AntiPatternFinding] = []
        scanned_files: list[str] = []
        start = time.time()

        for path, content, _ in scanner.scan(req.path):
            ext = path.suffix.lower()
            for det in detectors:
                if det.supports(ext):
                    findings = det.scan(path, content)
                    for f in findings:
                        all_findings.append(AntiPatternFinding(**f.model_dump()))
                    scanned_files.append(str(path))
                    break
            job["progress"] = min(job["progress"] + 10, 95)

        score = score_findings(all_findings, len(scanned_files))

        by_severity: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        by_category: dict[str, int] = {}
        for f in all_findings:
            by_severity[f.severity] = by_severity.get(f.severity, 0) + 1
            by_category[f.category] = by_category.get(f.category, 0) + 1

        duration_ms = int((time.time() - start) * 1000)

        result = ScanResult(
            job_id=job_id,
            status="completed",
            overall_score=score.overall_score,
            grade=score.grade,
            findings=all_findings,
            category_scores={
                cat: CategoryScore(
                    category=cat,
                    score=cs.score,
                    findings_count=cs.findings_count,
                    severity_counts=cs.severity_counts,
                )
                for cat, cs in score.category_scores.items()
            },
            summary=ScanSummary(
                files_scanned=len(scanned_files),
                total_findings=len(all_findings),
                by_severity=by_severity,
                by_category=by_category,
                ai_specific_count=score.ai_specific_count,
                score_breakdown=score.breakdown.to_dict(),
            ),
            scanned_files=scanned_files,
            scan_duration_ms=duration_ms,
        )

        _results[job_id] = result
        job["status"] = "completed"
        job["progress"] = 100
        job["completed_at"] = datetime.now(timezone.utc)

    except Exception as e:
        job["status"] = "failed"
        job["error_message"] = str(e)
        job["completed_at"] = datetime.now(timezone.utc)
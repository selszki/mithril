# ForgeBench API Models — Pydantic request/response models

from __future__ import annotations

from datetime import datetime
from typing import Literal, Optional

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    path: str = Field(..., description="File, directory, or GitHub URL to scan")
    source_type: Literal["local", "github"] = Field(default="local", description="Source type")
    format: Literal["json", "html", "markdown", "summary"] = Field(default="summary", description="Report format")
    threshold: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = Field(default="MEDIUM", description="Minimum severity to report")
    extensions: Optional[list[str]] = Field(default=None, description="File extensions to scan (e.g. ['.py', '.js'])")
    exclude_patterns: Optional[list[str]] = Field(default=None, description="Patterns to exclude")


class AntiPatternFinding(BaseModel):
    pattern_id: str
    pattern_name: str
    severity: str
    category: str
    file: str
    line: int
    matched_text: str
    context: str
    ai_specific: bool
    fix: str
    references: list[str]
    confidence: float


class ArchitectureViolation(BaseModel):
    pattern: str
    description: str
    status: Literal["GOOD", "BAD"]
    file: str
    severity: str
    recommendation: str


class ScanSummary(BaseModel):
    files_scanned: int
    total_findings: int
    by_severity: dict[str, int]
    by_category: dict[str, int]
    ai_specific_count: int
    architecture_violations: int
    score_breakdown: dict[str, float]


class ScanResult(BaseModel):
    job_id: str
    status: str
    overall_score: int
    grade: str
    findings: list[AntiPatternFinding]
    architecture_violations: list[ArchitectureViolation]
    summary: ScanSummary
    scanned_files: list[str]
    scan_duration_ms: int
    generated_at: str


class ScanStatusResponse(BaseModel):
    job_id: str
    status: Literal["queued", "running", "completed", "failed"]
    progress: Optional[int] = Field(default=None, description="Progress percentage (0-100)")
    started_at: Optional[str] = None
    completed_at: Optional[str] = None
    error_message: Optional[str] = None


class HealthResponse(BaseModel):
    status: str
    version: str
    jobs_in_queue: int
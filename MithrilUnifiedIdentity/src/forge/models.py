#!/usr/bin/env python3
"""
MITHRILForge Models — Type definitions for the Forge system.
"""
from enum import Enum
from dataclasses import dataclass, field, asdict
from typing import Optional
from pathlib import Path


# ── Enums ─────────────────────────────────────────────────────────────────────

class StageStatus(Enum):
    PASSED = "passed"
    FAILED = "failed"
    SKIPPED = "skipped"


class CycleState(Enum):
    RUNNING = "running"
    IMPROVED = "improved"
    FAILED = "failed"
    ESCALATED = "escalated"


# ── Stage Definitions ─────────────────────────────────────────────────────────

PRE_COMMIT_STAGES = [
    {"id": "lint", "name": "Pre-Commit Lint", "timeout_s": 30},
    {"id": "format", "name": "Format Check", "timeout_s": 20},
    {"id": "typecheck", "name": "Type Check", "timeout_s": 60},
]

PERSONA_AUDIT_STAGES = [
    {"id": "forge_scan", "name": "ForgeBench Scan", "timeout_s": 120},
    {"id": "arch_benchmark", "name": "Architecture Benchmark", "timeout_s": 60},
    {"id": "score", "name": "Quality Score", "timeout_s": 10},
    {"id": "fix_plan", "name": "Fix Planning", "timeout_s": 30},
    {"id": "auto_fix", "name": "Auto-Fix", "timeout_s": 60},
]

AUTO_FIX_STAGES = [
    {"id": "generate_fix", "name": "Generate Fix", "timeout_s": 60},
    {"id": "apply_patch", "name": "Apply Patch", "timeout_s": 30},
    {"id": "verify_syntax", "name": "Verify Syntax", "timeout_s": 10},
]

VERIFY_STAGES = [
    {"id": "compile", "name": "Compile Check", "timeout_s": 30},
    {"id": "tests", "name": "Test Suite", "timeout_s": 120},
    {"id": "re_scan", "name": "Re-Scan Verification", "timeout_s": 60},
    {"id": "deploy_check", "name": "Deploy Readiness", "timeout_s": 10},
]

DEPLOY_STAGES = [
    {"id": "merge", "name": "Merge to Main", "timeout_s": 30},
    {"id": "tag", "name": "Tag Release", "timeout_s": 10},
]


# ── Core Models ────────────────────────────────────────────────────────────────

@dataclass
class AuditFinding:
    file: str
    line: int
    pattern_id: str
    pattern_name: str
    severity: str
    category: str
    description: str = ""
    fix: str = ""
    ai_specific: bool = False
    root_cause_id: Optional[str] = None  # cross-product deduplication key


@dataclass
class FixPatch:
    id: str
    file: str
    line: int
    line_count: int = 1
    description: str = ""
    new_code: str = ""
    verified: bool = False


@dataclass
class StageResult:
    id: str
    name: str
    status: StageStatus
    duration_ms: int = 0
    error: Optional[str] = None
    findings_count: int = 0
    output: str = ""
    exit_code: int = 0
    commands: list = field(default_factory=list)
    started_at: str = ""
    finished_at: str = ""


@dataclass
class AuditResult:
    product: str
    auditor: str
    findings: list[AuditFinding]
    fixes: list[FixPatch]
    score_before: float
    score_after: float
    duration_ms: int
    improvement_pct: float = 0.0


# ── Improvement Loop ──────────────────────────────────────────────────────────

@dataclass
class ImprovementReport:
    id: str
    product: str
    outcome: str
    score_before: float
    score_after: float
    improvement_pct: float
    findings_addressed: int
    fixes_applied: int
    duration_ms: int
    stages: list[str]
    findings: list[dict]


# ── Root Cause Grouping ────────────────────────────────────────────────────────

@dataclass
class RootCause:
    id: str
    pattern_id: str
    pattern_name: str
    source_file_pattern: str  # e.g., "product_scaffold.py lines 40-60"
    affected_files: list[str]
    affected_products: list[str]
    total_occurrences: int
    severity: str

    @classmethod
    def from_findings(cls, findings: list[dict]) -> list["RootCause"]:
        """Group findings by shared pattern_id + similar file naming."""
        from collections import defaultdict

        groups = defaultdict(list)
        for f in findings:
            pid = f.get("pattern_id", "unknown")
            path = f.get("file", "")
            fname = path.rsplit("/", 1)[-1] if "/" in path else path
            groups[f"{pid}:{fname}"].append(f)

        root_causes = []
        for key, group in groups.items():
            if len(group) >= 2:
                pid, fname = key.split(":", 1)
                files = list(set(f.get("file", "") for f in group))
                products = list(set(Path(f.get("file", "")).parts[0] if "/" in f.get("file", "") else "unknown" for f in group))
                root_causes.append(cls(
                    id=f"rc-{pid}-{abs(hash(fname)) % 10000:04d}",
                    pattern_id=pid,
                    pattern_name=group[0].get("pattern_name", pid),
                    source_file_pattern=f"shared pattern in {fname} (affects {len(group)} files)",
                    affected_files=files,
                    affected_products=products,
                    total_occurrences=len(group),
                    severity=group[0].get("severity", "MEDIUM"),
                ))
        return root_causes


# ── Product Targets ────────────────────────────────────────────────────────────

@dataclass
class ProductTarget:
    product: str
    score_floor: float
    critical_floor: int
    high_floor: int
    notify_on_drop: bool = True


# ── False Positive Classification ─────────────────────────────────────────────

@dataclass
class FPClassification:
    pattern_id: str
    file_pattern: str  # e.g., "src/generated/*.py"
    severity_adjustment: float  # e.g., -1.0 to reduce severity
    confirmed_by: str  # human or "auto-agree"
    classified_at: str
    occurrences_suppressed: int = 0


# ── Cross-Product Issue ────────────────────────────────────────────────────────

@dataclass
class CrossProductIssue:
    pattern_id: str
    pattern_name: str
    severity: str
    affected_products: list[str]
    total_occurrences: int
    portfolio_risk: str  # "low" | "medium" | "high" | "critical"
    recommended_action: str

    @staticmethod
    def compute_risk(severity: str, total_occurrences: int) -> str:
        sev_weight = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
        risk_score = sev_weight.get(severity, 1) * total_occurrences
        if risk_score >= 20:
            return "critical"
        elif risk_score >= 10:
            return "high"
        elif risk_score >= 5:
            return "medium"
        return "low"


# ── Score History ─────────────────────────────────────────────────────────────

@dataclass
class ScoreSnapshot:
    product: str
    score: float
    grade: str
    critical: int
    high: int
    medium: int
    low: int
    ai_specific: int
    test_pass_rate: float
    scanned_at: str


# ── Verify Fix Result ─────────────────────────────────────────────────────────

@dataclass
class VerifyFixResult:
    finding_id: str
    file: str
    line: int
    pattern_id: str
    still_present: bool
    verified_at: str
    new_issues_introduced: int
    test_regression: bool


# ── Trend Alert ───────────────────────────────────────────────────────────────

@dataclass
class TrendAlert:
    product: str
    direction: str  # "improving" | "degrading" | "stable"
    score_delta: float
    previous_score: float
    current_score: float
    threshold_pct: float
    triggered: bool
    message: str
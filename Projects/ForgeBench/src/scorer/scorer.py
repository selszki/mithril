# ForgeBench Scorer — Scoring engine for anti-pattern findings
"""
Computes overall quality scores from anti-pattern findings.
Score = max(0, 100 - Σ(SEVERITY × CONFIDENCE × PREVALENCE))
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Literal

from ..analyzer.anti_patterns import AntiPatternFinding, SEVERITY_MAP

SeverityLiteral = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"]
RiskTierLiteral = Literal["A", "B", "C", "D", "F"]


@dataclass
class ScorerConfig:
    critical_weight: int = 25
    high_weight: int = 15
    medium_weight: int = 7
    low_weight: int = 2


@dataclass
class ScoreBreakdown:
    critical_penalty: float = 0.0
    high_penalty: float = 0.0
    medium_penalty: float = 0.0
    low_penalty: float = 0.0
    ai_specific_penalty: float = 0.0
    total_penalty: float = 0.0

    def to_dict(self) -> dict[str, float]:
        return {
            "critical_penalty": self.critical_penalty,
            "high_penalty": self.high_penalty,
            "medium_penalty": self.medium_penalty,
            "low_penalty": self.low_penalty,
            "ai_specific_penalty": self.ai_specific_penalty,
            "total_penalty": self.total_penalty,
        }


@dataclass
class CategoryScore:
    category: str
    score: float
    findings_count: int
    severity_counts: dict[str, int]


@dataclass
class ScanScore:
    overall_score: int
    grade: RiskTierLiteral
    breakdown: ScoreBreakdown
    category_scores: dict[str, CategoryScore]
    total_findings: int
    ai_specific_count: int
    files_analyzed: int

    def to_dict(self) -> dict:
        return {
            "overall_score": self.overall_score,
            "grade": self.grade,
            "breakdown": self.breakdown.to_dict(),
            "category_scores": {
                cat: {
                    "score": cs.score,
                    "findings_count": cs.findings_count,
                    "severity_counts": cs.severity_counts,
                }
                for cat, cs in self.category_scores.items()
            },
            "total_findings": self.total_findings,
            "ai_specific_count": self.ai_specific_count,
            "files_analyzed": self.files_analyzed,
        }


def compute_prevalence(count: int) -> float:
    """Prevalence multiplier based on how often a pattern appears."""
    if count == 0:
        return 0.0
    if count == 1:
        return 0.3
    if count <= 3:
        return 0.5
    if count <= 10:
        return 0.75
    return 1.0


def grade_from_score(score: int) -> RiskTierLiteral:
    """Map numeric score to letter grade."""
    if score >= 90:
        return "A"
    if score >= 70:
        return "B"
    if score >= 50:
        return "C"
    if score >= 20:
        return "D"
    return "F"


def score_findings(
    findings: list[AntiPatternFinding],
    files_analyzed: int = 0,
) -> ScanScore:
    """
    Compute overall quality score from a list of anti-pattern findings.

    Formula: score = max(0, 100 - Σ(SEVERITY_WEIGHT × CONFIDENCE × PREVALENCE))
    """
    breakdown = ScoreBreakdown()
    severity_counts: dict[str, int] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    category_data: dict[str, dict[str, int]] = {}

    # Count occurrences per pattern_id to compute prevalence
    pattern_occurrences: dict[str, int] = {}
    for f in findings:
        pattern_occurrences[f.pattern_id] = pattern_occurrences.get(f.pattern_id, 0) + 1

    for finding in findings:
        sev = finding.severity
        conf = finding.confidence
        occ = pattern_occurrences.get(finding.pattern_id, 1)
        prev = compute_prevalence(occ)

        weight = SEVERITY_MAP[sev].weight
        penalty = weight * conf * prev

        if sev == "CRITICAL":
            breakdown.critical_penalty += penalty
        elif sev == "HIGH":
            breakdown.high_penalty += penalty
        elif sev == "MEDIUM":
            breakdown.medium_penalty += penalty
        elif sev == "LOW":
            breakdown.low_penalty += penalty

        if finding.ai_specific:
            breakdown.ai_specific_penalty += penalty * 0.5

        severity_counts[sev] = severity_counts.get(sev, 0) + 1

        if finding.category not in category_data:
            category_data[finding.category] = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
        category_data[finding.category][sev] += 1

    breakdown.total_penalty = (
        breakdown.critical_penalty
        + breakdown.high_penalty
        + breakdown.medium_penalty
        + breakdown.low_penalty
    )

    raw_score = 100.0 - breakdown.total_penalty
    overall_score = max(0, min(100, int(round(raw_score))))
    grade = grade_from_score(overall_score)

    # Compute per-category scores
    category_scores: dict[str, CategoryScore] = {}
    all_categories = set(cat for cat, _ in category_data.items())
    if not all_categories:
        all_categories = {"completeness", "security", "performance", "architecture", "style"}

    for cat in all_categories:
        sev_counts = category_data.get(cat, {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0})
        cat_total = sum(sev_counts.values())
        cat_penalty = sum(
            SEVERITY_MAP[sev].weight * 0.5 * count
            for sev, count in sev_counts.items()
        )
        cat_score = max(0.0, 100.0 - cat_penalty)
        category_scores[cat] = CategoryScore(
            category=cat,
            score=cat_score,
            findings_count=cat_total,
            severity_counts=sev_counts,
        )

    ai_specific_count = sum(1 for f in findings if f.ai_specific)

    return ScanScore(
        overall_score=overall_score,
        grade=grade,
        breakdown=breakdown,
        category_scores=category_scores,
        total_findings=len(findings),
        ai_specific_count=ai_specific_count,
        files_analyzed=files_analyzed,
    )


def format_grade_description(grade: RiskTierLiteral) -> str:
    """Return human-readable interpretation of a grade."""
    descriptions = {
        "A": "Production-ready, minimal issues",
        "B": "Minor issues, acceptable with review",
        "C": "Moderate issues, remediation recommended",
        "D": "Significant anti-patterns, needs work",
        "F": "Critical failures, not production-ready",
    }
    return descriptions.get(grade, "Unknown")
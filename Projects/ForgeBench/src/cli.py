#!/usr/bin/env python3
# ForgeBench CLI — Click-based command-line interface
"""
ForgeBench: AI-Written Code Stress Tester

Usage:
    forgebench scan <path> [options]
    forgebench scan /path/to/code --format html --output report.html
    forgebench scan . --format markdown --threshold HIGH
    forgebench scan https://github.com/user/repo --format json
    forgebench --version

Examples:
    forgebench scan ./src --format summary --threshold HIGH
    forgebench scan . --format html --output report.html
    forgebench scan . --format json --extensions .py,.js --exclude node_modules,__pycache__
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
import sys
import tempfile
import time
import uuid
from collections import defaultdict
from pathlib import Path
from typing import Iterator, Literal

import click

# Add src to path for imports
sys.path.insert(0, str(Path(__file__).parent.parent / "src"))

from analyzer.anti_patterns import (
    ANTI_PATTERNS,
    AntiPattern,
    AntiPatternFinding,
    ArchitectureViolation,
    SEVERITY_MAP,
    CATEGORY_COLORS,
    get_pattern_by_id,
)
from scanner.file_scanner import DirectoryScanner, ScanError, _is_github_url, _clone_github
from scanner.detectors.python_detector import PythonDetector
from scanner.detectors.javascript_detector import JavaScriptDetector
from scanner.detectors.typescript_detector import TypeScriptDetector
from scanner.detectors.generic_detector import GenericDetector
from scorer.scorer import ScoringEngine, GRADE_COLORS
from reporters.report_generator import ReportGenerator, ScanReport, ScanSummary


# ── Constants ──────────────────────────────────────────────────────────────────

DEFAULT_EXTENSIONS = [".py", ".js", ".mjs", ".ts", ".tsx", ".jsx", ".go", ".rs", ".java", ".cs"]
DEFAULT_EXCLUDE = ["node_modules", "__pycache__", ".git", "venv", ".venv", ".pytest_cache", "build", "dist"]
VERSION = "1.0.0"


# ── Detector registry ──────────────────────────────────────────────────────────

def _get_detector(ext: str):
    for detector in [
        PythonDetector(),
        JavaScriptDetector(),
        TypeScriptDetector(),
        GenericDetector(),
    ]:
        if detector.supports(ext):
            return detector
    return GenericDetector()


# ── Architecture benchmarks ────────────────────────────────────────────────────

ARCH_BENCHMARKS: list[dict] = [
    {
        "pattern": "error_handling",
        "description": "Errors logged and reported — never silently swallowed",
        "bad_patterns": [r"except\s*:\s*pass", r"except\s*:\s*return\s+None"],
        "good_patterns": [r"logger\.error\(", r"log\.exception\(", r"raise\s+\w+Error"],
    },
    {
        "pattern": "input_validation",
        "description": "All external input must be validated",
        "bad_patterns": [r"request\.json\s*\[\s*['\"]?\w+['\"]?\s*\]"],
        "good_patterns": [r"pydantic", r"marshmallow", r"\.is_valid", r"validate\("],
    },
    {
        "pattern": "db_connection_pooling",
        "description": "DB connections must use pooling and context managers",
        "bad_patterns": [r"mysql\.connector\.connect\(\)[^;]*$", r"pymysql\.connect\(\)[^;]*$"],
        "good_patterns": [r"pool\s*=", r"sessionmaker", r"cursor\s*as\s+cur"],
    },
    {
        "pattern": "async_pattern",
        "description": "Async I/O must not use blocking calls in the event loop",
        "bad_patterns": [r"requests\.get\(", r"requests\.post\(", r"time\.sleep\("],
        "good_patterns": [r"await\s+asyncio\.gather", r"aiohttp", r"httpx\.AsyncClient"],
    },
    {
        "pattern": "secrets_management",
        "description": "Secrets loaded from env vars, never hardcoded",
        "bad_patterns": [r'["\']sk[-_][a-zA-Z0-9]{16,}', r'api_key\s*=\s*["\'][^"\']{8,}'],
        "good_patterns": [r"os\.environ\[", r"os\.getenv\(", r"pydantic.*secret"],
    },
]


# ── Core scan function ─────────────────────────────────────────────────────────

def _run_scan(
    target: str,
    extensions: list[str] | None = None,
    exclude_patterns: list[str] | None = None,
    threshold: str = "MEDIUM",
) -> tuple[list[AntiPatternFinding], list[ArchitectureViolation], list[str]]:
    """
    Run the full scan and return (findings, arch_violations, scanned_files).
    """
    extensions = extensions or DEFAULT_EXTENSIONS
    exclude_patterns = exclude_patterns or DEFAULT_EXCLUDE

    scanner = DirectoryScanner(
        extensions=set(extensions),
        exclude_patterns=set(exclude_patterns),
    )

    all_findings: list[AntiPatternFinding] = []
    scanned_files: list[str] = []
    temp_dir: Path | None = None

    for fp, content, tdir in scanner.scan(target):
        temp_dir = tdir
        ext = fp.suffix.lower()
        detector = _get_detector(ext)
        findings = detector.scan(fp, content)
        all_findings.extend(findings)
        scanned_files.append(str(fp))

    # Architecture benchmarks
    arch_violations: list[ArchitectureViolation] = []
    for arch_pat in ARCH_BENCHMARKS:
        for fp_str in scanned_files:
            fp = Path(fp_str)
            try:
                content = fp.read_text(errors="ignore")
            except Exception:
                continue
            bad = any(
                bool(re.search(p, content, re.IGNORECASE))
                for p in arch_pat["bad_patterns"]
            )
            if bad:
                arch_violations.append(ArchitectureViolation(
                    pattern=arch_pat["pattern"],
                    description=arch_pat["description"],
                    status="BAD",
                    file=fp_str,
                    severity="HIGH",
                    recommendation=f"Address: {arch_pat['description']}",
                ))

    # Cleanup
    if temp_dir and temp_dir.exists():
        shutil.rmtree(temp_dir, ignore_errors=True)

    # Filter by threshold
    threshold_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    min_level = threshold_order.get(threshold, 0)
    filtered_findings = [
        f for f in all_findings
        if threshold_order.get(f.severity, 9) <= min_level
    ]

    return filtered_findings, arch_violations, scanned_files


# ── CLI group ─────────────────────────────────────────────────────────────────

@click.group()
@click.version_option(version=VERSION)
def cli():
    """ForgeBench — AI-Written Code Stress Tester"""
    pass


# ── scan command ──────────────────────────────────────────────────────────────

@cli.command()
@click.argument("path", type=str)
@click.option(
    "--format", "-f",
    type=click.Choice(["json", "html", "markdown", "summary"]),
    default="summary",
    help="Output format (default: summary)",
)
@click.option(
    "--output", "-o",
    type=click.Path(dir_okay=False, writable=True),
    default=None,
    help="Write output to file",
)
@click.option(
    "--threshold", "-t",
    type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "LOW"]),
    default="MEDIUM",
    help="Minimum severity to report (default: MEDIUM)",
)
@click.option(
    "--extensions", "-e",
    type=str,
    default=None,
    help="Comma-separated list of extensions to scan (e.g. .py,.js,.ts)",
)
@click.option(
    "--exclude", "-x",
    type=str,
    default=None,
    help="Comma-separated patterns to exclude (e.g. node_modules,__pycache__)",
)
@click.option(
    "--regression",
    is_flag=True,
    default=False,
    help="Run in RedFlag regression mode (reads RedFlag DB)",
)
@click.option(
    "--ref-db",
    type=click.Path(exists=True, dir_okay=False),
    default=None,
    help="Path to RedFlag's ChromaDB reference store",
)
def scan(
    path: str,
    format: str,
    output: str | None,
    threshold: str,
    extensions: str | None,
    exclude: str | None,
    regression: bool,
    ref_db: str | None,
):
    """
    Scan a file, directory, or GitHub URL for AI anti-patterns.

    Examples:

        forgebench scan ./src --format html --output report.html

        forgebench scan . --format json --threshold HIGH

        forgebench scan https://github.com/user/repo --format markdown
    """
    start = time.time()

    # Regression mode — ForgeBench ↔ RedFlag integration
    if regression:
        _run_regression_mode(output, format, ref_db)
        return

    # Parse extensions and exclusions
    ext_list = [f".{e.strip().lstrip('.')}" for e in extensions.split(",")] if extensions else None
    excl_list = [e.strip() for e in exclude.split(",")] if exclude else None

    # GitHub URL check
    is_github = _is_github_url(path)
    target_path = path

    if is_github:
        click.echo(f"Cloning GitHub repository...")
        try:
            temp_dir = _clone_github(path)
            target_path = str(temp_dir)
            click.echo(f"Scanning cloned repository...")
        except ScanError as e:
            click.echo(f"Error: {e}", err=True)
            sys.exit(2)

    try:
        findings, arch_violations, scanned_files = _run_scan(
            target=target_path,
            extensions=ext_list,
            exclude_patterns=excl_list,
            threshold=threshold,
        )
    except ScanError as e:
        click.echo(f"Error: {e}", err=True)
        sys.exit(2)

    duration_ms = int((time.time() - start) * 1000)

    # Score
    scorer = ScoringEngine()
    score, grade, breakdown, _ = scorer.score(findings, len(scanned_files))

    summary = ScanSummary(
        files_scanned=len(scanned_files),
        total_findings=len(findings),
        by_severity={
            "CRITICAL": sum(1 for f in findings if f.severity == "CRITICAL"),
            "HIGH": sum(1 for f in findings if f.severity == "HIGH"),
            "MEDIUM": sum(1 for f in findings if f.severity == "MEDIUM"),
            "LOW": sum(1 for f in findings if f.severity == "LOW"),
        },
        by_category=dict(
            (cat, sum(1 for f in findings if f.category == cat))
            for cat in set(f.category for f in findings)
        ),
        ai_specific_count=sum(1 for f in findings if f.ai_specific),
        architecture_violations=len(arch_violations),
        score_breakdown=breakdown.severity_weights,
    )

    import datetime
    generated_at = datetime.datetime.now(datetime.timezone.utc).isoformat()

    report = ScanReport(
        job_id=str(uuid.uuid4()),
        overall_score=score,
        grade=grade,
        findings=findings,
        architecture_violations=arch_violations,
        summary=summary,
        scanned_files=scanned_files,
        scan_duration_ms=duration_ms,
        generated_at=generated_at,
    )

    gen = ReportGenerator()
    output_str = gen.generate(report, format=format)

    if output:
        Path(output).write_text(output_str)
        click.echo(f"[ForgeBench] Written to {output}")
    else:
        click.echo(output_str)

    # Exit code: 0 = clean, 1 = issues found
    has_critical_or_high = any(
        f.severity in ("CRITICAL", "HIGH") for f in findings
    )
    sys.exit(1 if has_critical_or_high else 0)


# ── RedFlag regression mode ────────────────────────────────────────────────────

def _run_regression_mode(output: str | None, fmt: str, ref_db: str | None):
    """Run ForgeBench in regression mode, reading from RedFlag's SQLite DB."""
    import os

    db_path = os.environ.get("REDFLAG_DB", "/tmp/redflag_monitor.db")
    chroma_dir = ref_db or os.environ.get("REDFLAG_CHROMA_DIR", "/tmp/redflag_chroma")

    if not os.path.exists(db_path):
        click.echo(f"Error: RedFlag DB not found at {db_path}", err=True)
        click.echo("Set REDFLAG_DB env var or run RedFlag Agent Observer first.", err=True)
        sys.exit(2)

    conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    cur = conn.cursor()

    cur.execute("""
        SELECT agent_id, overall_score, critical_count, high_count,
               medium_count, file_path, created_at
        FROM code_review_reports
        ORDER BY agent_id, created_at DESC
    """)
    rows = cur.fetchall()
    conn.close()

    if not rows:
        click.echo("No code review data in RedFlag DB yet — no regressions to report.")
        sys.exit(0)

    by_agent: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        by_agent[r["agent_id"]].append(dict(r))

    regressions = []
    for agent_id, history in by_agent.items():
        history.sort(key=lambda x: x["created_at"], reverse=True)
        latest = history[0]
        if latest["overall_score"] is None:
            continue
        prev = history[1:6]
        if not prev:
            continue
        avg_prev = sum(h["overall_score"] for h in prev) / len(prev)
        delta = latest["overall_score"] - avg_prev
        if delta <= -10:
            regressions.append({
                "agent_id": agent_id,
                "latest_score": latest["overall_score"],
                "rolling_avg": round(avg_prev, 1),
                "delta": round(delta, 1),
                "critical": latest["critical_count"] or 0,
                "high": latest["high_count"] or 0,
                "file": latest["file_path"],
                "at": latest["created_at"],
            })

    if fmt == "json":
        result = {"regressions": regressions, "count": len(regressions)}
        out_str = json.dumps(result, indent=2)
    else:
        lines = ["=" * 56, "  ForgeBench — Agent Score Regressions", "=" * 56]
        if not regressions:
            lines.append("No score regressions detected (delta > 10 points).")
        else:
            for r in regressions:
                lines += [
                    f"\n  Agent: {r['agent_id'][:8]}...",
                    f"    Score:  {r['latest_score']:.0f}/100  (rolling avg {r['rolling_avg']:.0f}, Δ{r['delta']:+.0f})",
                    f"    Issues: {r['critical']}c / {r['high']}h / {r.get('medium', 0)}m",
                    f"    File:   {r['file']}",
                    f"    At:     {r['at']}",
                ]
        out_str = "\n".join(lines)

    if output:
        Path(output).write_text(out_str)
        click.echo(f"[ForgeBench] Regressions written to {output}")
    else:
        click.echo(out_str)


# ── Entry point ────────────────────────────────────────────────────────────────

def main():
    cli(prog_name="forgebench")


if __name__ == "__main__":
    main()
# ForgeBench Report Generator — JSON, HTML, Markdown output
"""
Generates scan reports in multiple formats from ScanScore and findings.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..analyzer.anti_patterns import AntiPatternFinding
from ..scorer.scorer import ScanScore, format_grade_description


def _severity_color(severity: str) -> str:
    colors = {
        "CRITICAL": "#ef4444",
        "HIGH": "#f97316",
        "MEDIUM": "#eab308",
        "LOW": "#6b7280",
    }
    return colors.get(severity, "#6b7280")


def _grade_color(grade: str) -> str:
    colors = {"A": "#22c55e", "B": "#84cc16", "C": "#eab308", "D": "#f97316", "F": "#ef4444"}
    return colors.get(grade, "#6b7280")


def _category_color(category: str) -> str:
    colors = {
        "completeness": "#f97316",
        "security": "#ef4444",
        "performance": "#eab308",
        "architecture": "#8b5cf6",
        "style": "#6b7280",
    }
    return colors.get(category, "#6b7280")


def generate_json(score: ScanScore, findings: list[AntiPatternFinding]) -> str:
    """Generate machine-readable JSON report."""
    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "tool": "ForgeBench",
        "version": "1.0.0",
        "score": score.to_dict(),
        "grade_description": format_grade_description(score.grade),
        "findings": [
            {
                "pattern_id": f.pattern_id,
                "pattern_name": f.pattern_name,
                "severity": f.severity,
                "category": f.category,
                "file": f.file,
                "line": f.line,
                "matched_text": f.matched_text,
                "context": f.context,
                "ai_specific": f.ai_specific,
                "fix": f.fix,
                "references": f.references,
                "confidence": f.confidence,
            }
            for f in findings
        ],
    }
    return json.dumps(report, indent=2)


def generate_html(score: ScanScore, findings: list[AntiPatternFinding]) -> str:
    """Generate styled HTML report."""
    by_severity: dict[str, list[AntiPatternFinding]] = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": []}
    for f in findings:
        if f.severity in by_severity:
            by_severity[f.severity].append(f)

    findings_rows = ""
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        for f in by_severity.get(sev, []):
            findings_rows += f"""
            <tr class="finding-row" data-severity="{sev}">
                <td><span class="severity-badge" style="background:{_severity_color(sev)}">{sev}</span></td>
                <td><strong>{f.pattern_name}</strong><br><code>{f.file}:{f.line}</code></td>
                <td>{f.matched_text[:80]}</td>
                <td>{f.fix[:100]}</td>
                <td>{"✓" if f.ai_specific else "—"}</td>
            </tr>"""

    category_rows = ""
    for cat, cs in sorted(score.category_scores.items()):
        category_rows += f"""
        <tr>
            <td><span class="category-dot" style="background:{_category_color(cat)}"></span>{cat}</td>
            <td>{cs.findings_count}</td>
            <td>{cs.severity_counts.get("CRITICAL", 0)}</td>
            <td>{cs.severity_counts.get("HIGH", 0)}</td>
            <td>{cs.severity_counts.get("MEDIUM", 0)}</td>
            <td>{cs.severity_counts.get("LOW", 0)}</td>
            <td>{cs.score:.0f}</td>
        </tr>"""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ForgeBench Report</title>
<style>
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; background: #0f172a; color: #e2e8f0; padding: 2rem; }}
  .container {{ max-width: 1200px; margin: 0 auto; }}
  h1 {{ color: #f8fafc; margin-bottom: 0.5rem; }}
  .meta {{ color: #94a3b8; font-size: 0.875rem; margin-bottom: 2rem; }}
  .score-card {{ background: linear-gradient(135deg, #1e293b, #334155); border-radius: 12px; padding: 2rem; margin-bottom: 2rem; display: flex; align-items: center; gap: 2rem; }}
  .grade-badge {{ width: 100px; height: 100px; border-radius: 50%; display: flex; align-items: center; justify-content: center; font-size: 3rem; font-weight: bold; color: #0f172a; background: {_grade_color(score.grade)}; }}
  .score-info h2 {{ font-size: 2.5rem; margin-bottom: 0.25rem; }}
  .score-info p {{ color: #94a3b8; }}
  .stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 1rem; margin-bottom: 2rem; }}
  .stat-card {{ background: #1e293b; border-radius: 8px; padding: 1rem; text-align: center; }}
  .stat-card .value {{ font-size: 1.5rem; font-weight: bold; }}
  .stat-card .label {{ color: #94a3b8; font-size: 0.75rem; text-transform: uppercase; }}
  .section {{ background: #1e293b; border-radius: 8px; padding: 1.5rem; margin-bottom: 1.5rem; }}
  h3 {{ color: #f8fafc; margin-bottom: 1rem; border-bottom: 1px solid #334155; padding-bottom: 0.5rem; }}
  table {{ width: 100%; border-collapse: collapse; }}
  th, td {{ padding: 0.75rem; text-align: left; border-bottom: 1px solid #334155; }}
  th {{ color: #94a3b8; font-size: 0.75rem; text-transform: uppercase; }}
  tr:hover {{ background: #334155; }}
  .severity-badge {{ padding: 0.25rem 0.5rem; border-radius: 4px; font-size: 0.75rem; font-weight: bold; color: white; }}
  .category-dot {{ display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 0.5rem; }}
  code {{ background: #334155; padding: 0.125rem 0.375rem; border-radius: 4px; font-size: 0.875rem; }}
  .ai-badge {{ color: #22c55e; font-weight: bold; }}
</style>
</head>
<body>
<div class="container">
  <h1>🔍 ForgeBench Scan Report</h1>
  <p class="meta">Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}</p>

  <div class="score-card">
    <div class="grade-badge">{score.grade}</div>
    <div class="score-info">
      <h2>{score.overall_score}/100</h2>
      <p>{format_grade_description(score.grade)}</p>
    </div>
  </div>

  <div class="stats-grid">
    <div class="stat-card"><div class="value">{score.total_findings}</div><div class="label">Total Findings</div></div>
    <div class="stat-card"><div class="value">{score.ai_specific_count}</div><div class="label">AI-Specific</div></div>
    <div class="stat-card"><div class="value">{score.files_analyzed}</div><div class="label">Files Scanned</div></div>
    <div class="stat-card"><div class="value" style="color:{_severity_color('CRITICAL')}">{sum(1 for f in findings if f.severity == 'CRITICAL')}</div><div class="label">Critical</div></div>
    <div class="stat-card"><div class="value" style="color:{_severity_color('HIGH')}">{sum(1 for f in findings if f.severity == 'HIGH')}</div><div class="label">High</div></div>
  </div>

  <div class="section">
    <h3>📊 Category Breakdown</h3>
    <table>
      <thead><tr><th>Category</th><th>Findings</th><th>CRIT</th><th>HIGH</th><th>MED</th><th>LOW</th><th>Score</th></tr></thead>
      <tbody>{category_rows}</tbody>
    </table>
  </div>

  <div class="section">
    <h3>⚠️ Findings ({len(findings)} total)</h3>
    <table>
      <thead><tr><th>Severity</th><th>Pattern / Location</th><th>Matched Text</th><th>Fix Suggestion</th><th>AI-Specific</th></tr></thead>
      <tbody>{findings_rows}</tbody>
    </table>
  </div>
</div>
</body>
</html>"""


def generate_markdown(score: ScanScore, findings: list[AntiPatternFinding]) -> str:
    """Generate GitHub-flavored Markdown report."""
    lines = [
        "# 🔍 ForgeBench Scan Report",
        "",
        f"**Generated:** {datetime.now().strftime('%Y-%m-%d %H:%M:%S UTC')}",
        "",
        f"## Score: {score.overall_score}/100 — Grade: {score.grade}",
        "",
        f"_{format_grade_description(score.grade)}_",
        "",
        "### Summary",
        "",
        "| Metric | Value |",
        "|---------|-------|",
        f"| Total Findings | {score.total_findings} |",
        f"| AI-Specific Issues | {score.ai_specific_count} |",
        f"| Files Scanned | {score.files_analyzed} |",
        f"| Critical | {sum(1 for f in findings if f.severity == 'CRITICAL')} |",
        f"| High | {sum(1 for f in findings if f.severity == 'HIGH')} |",
        f"| Medium | {sum(1 for f in findings if f.severity == 'MEDIUM')} |",
        f"| Low | {sum(1 for f in findings if f.severity == 'LOW')} |",
        "",
        "### Category Breakdown",
        "",
        "| Category | Findings | CRIT | HIGH | MED | LOW | Score |",
        "|---------|---------|------|------|-----|-----|-------|",
    ]

    for cat, cs in sorted(score.category_scores.items()):
        lines.append(f"| {cat} | {cs.findings_count} | {cs.severity_counts.get('CRITICAL', 0)} | {cs.severity_counts.get('HIGH', 0)} | {cs.severity_counts.get('MEDIUM', 0)} | {cs.severity_counts.get('LOW', 0)} | {cs.score:.0f} |")

    lines.extend(["", "### Findings", ""])

    by_severity = {"CRITICAL": [], "HIGH": [], "MEDIUM": [], "LOW": []}
    for f in findings:
        if f.severity in by_severity:
            by_severity[f.severity].append(f)

    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW"]:
        items = by_severity.get(sev, [])
        if not items:
            continue
        lines.append(f"#### {sev} ({len(items)} findings)")
        lines.append("")
        for f in items:
            lines.append(f"**{f.pattern_name}**")
            lines.append(f"- File: `{f.file}:{f.line}`")
            lines.append(f"- Matched: `{f.matched_text[:80]}`")
            lines.append(f"- Fix: {f.fix}")
            if f.ai_specific:
                lines.append(f"- ⚠️ AI-Specific issue (confidence: {f.confidence:.0%})")
            lines.append("")

    return "\n".join(lines)


def generate_summary_text(score: ScanScore, findings: list[AntiPatternFinding]) -> str:
    """Generate brief summary for console output."""
    lines = [
        f"ForgeBench Scan Complete — Score: {score.overall_score}/100 (Grade: {score.grade})",
        f"{'─' * 60}",
        f"Total Findings: {score.total_findings} ({score.ai_specific_count} AI-specific)",
        f"Files Scanned: {score.files_analyzed}",
        "",
        "By Severity:",
        f"  CRITICAL: {sum(1 for f in findings if f.severity == 'CRITICAL')}",
        f"  HIGH:     {sum(1 for f in findings if f.severity == 'HIGH')}",
        f"  MEDIUM:   {sum(1 for f in findings if f.severity == 'MEDIUM')}",
        f"  LOW:      {sum(1 for f in findings if f.severity == 'LOW')}",
        "",
        "By Category:",
    ]

    for cat, cs in sorted(score.category_scores.items()):
        lines.append(f"  {cat}: {cs.findings_count} issues (score: {cs.score:.0f})")

    lines.extend(["", format_grade_description(score.grade)])

    return "\n".join(lines)


def write_report(
    score: ScanScore,
    findings: list[AntiPatternFinding],
    output_path: Path,
    format: Literal["json", "html", "markdown", "summary"] = "summary",
) -> None:
    """Write report to a file."""
    if format == "json":
        content = generate_json(score, findings)
    elif format == "html":
        content = generate_html(score, findings)
    elif format == "markdown":
        content = generate_markdown(score, findings)
    else:
        content = generate_summary_text(score, findings)

    output_path.write_text(content, encoding="utf-8")
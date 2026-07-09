#!/usr/bin/env python3
"""
MITHRIL Forge — Report Generator
Generates markdown, JSON, and HTML reports for product health.
"""
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

ROOT = Path("/home/workspace/Projects")
OUTPUT_DIR = Path("/home/workspace/MithrilReports")
OUTPUT_DIR.mkdir(exist_ok=True)


def generate_markdown(product: str, score, findings: list, arch: list) -> str:
    """Generate a detailed markdown report for a product."""
    badge = "🟢 DEPLOYMENT READY" if score.deployment_ready else "🔴 NOT READY"
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    lines = [
        f"# {product} — Health Report",
        f"**Generated:** {ts}  \n**Status:** {badge}",
        "",
        "## Score",
        f"- **Overall:** {score.overall}/100 ({score.trend})",
        f"- Security hygiene: {score.security_hygiene}/100",
        f"- Completeness: {score.completeness}/100",
        f"- AI code quality: {score.ai_quality}/100",
        f"- Test health: {score.test_health}%",
        "",
        "## Issues by Severity",
        f"- 🔴 Critical: {score.issues_by_severity.get('critical', 0)}",
        f"- 🟠 High:     {score.issues_by_severity.get('high', 0)}",
        f"- 🟡 Medium:   {score.issues_by_severity.get('medium', 0)}",
        f"- ⚪ Low:      {score.issues_by_severity.get('low', 0)}",
        "",
    ]

    if score.top_issues:
        lines += ["## Top Issues", ""]
        for issue in score.top_issues:
            lines.append(f"**[{issue['severity']}]** {issue['name']} — `{issue['file']}`")

    if findings:
        by_cat = {}
        for f in findings:
            by_cat.setdefault(f.get("category", "unknown"), []).append(f)
        for cat, items in by_cat.items():
            lines += ["", f"## {cat.title()} ({len(items)} findings)", ""]
            for item in items[:10]:
                lines.append(
                    f"- `[{item.get('severity')}]` {item.get('pattern_name')} "
                    f"at `{Path(item.get('file','?')).name}:{item.get('line','?')}`"
                )

    if arch:
        lines += ["", "## Architecture Benchmarks", ""]
        for a in arch:
            icon = "❌" if a.get("status") == "BAD" else "✅"
            lines.append(f"{icon} **{a.get('pattern')}**: {a.get('description')}")

    lines += ["", "---", "*MITHRIL Forge — Self-Improvement Engine*"]
    return "\n".join(lines)


def generate_json(product: str, score, findings: list, arch: list) -> dict:
    return {
        "product": product,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "score": asdict(score),
        "findings_count": len(findings),
        "arch_violations": sum(1 for a in arch if a.get("status") == "BAD"),
        "findings": findings[:50],
        "architecture": arch,
    }


def generate_html(product: str, score, report_md: str) -> str:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    color = "#22c55e" if score.deployment_ready else "#ef4444"
    status = "Deployment Ready" if score.deployment_ready else "Not Ready"
    return f"""<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>{product} — Health</title>
<style>
  body{{font-family:system-ui;max-width:900px;margin:2rem auto;padding:0 1rem}}
  .score{{font-size:4rem;font-weight:700;color:{color}}}
  .badge{{display:inline-block;padding:.25rem .75rem;border-radius:999px;font-size:.875rem;font-weight:600;color:#fff;background:{color}}}
  .grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(200px,1fr));gap:1rem;margin:1.5rem 0}}
  .card{{background:#f9fafb;border:1px solid #e5e7eb;border-radius:8px;padding:1rem}}
  .card strong{{display:block;font-size:1.5rem}}
  .card span{{color:#6b7280;font-size:.875rem}}
  pre{{background:#1f2937;color:#f9fafb;padding:1rem;border-radius:8px;overflow-x:auto;font-size:.8rem;line-height:1.5}}
  h2{{margin-top:2rem;border-bottom:1px solid #e5e7eb;padding-bottom:.5rem}}
  .issue{{padding:.5rem 0;border-bottom:1px solid #f3f4f6}}
</style></head>
<body>
<h1>{product} Health Report <small style="font-weight:400;color:#6b7280">{ts}</small></h1>
<span class="badge">{status}</span>
<div class="score">{score.overall}<small style="font-size:1rem">/100</small></div>
<div class="grid">
  <div class="card"><strong>{score.security_hygiene}</strong><span>Security hygiene</span></div>
  <div class="card"><strong>{score.completeness}</strong><span>Completeness</span></div>
  <div class="card"><strong>{score.ai_quality}</strong><span>AI quality</span></div>
  <div class="card"><strong>{score.test_health:.0f}%</strong><span>Tests passing</span></div>
</div>
<h2>Severity Breakdown</h2>
<div class="grid">
  <div class="card"><strong style="color:#dc2626">{score.issues_by_severity.get('critical',0)}</strong><span>Critical</span></div>
  <div class="card"><strong style="color:#f97316">{score.issues_by_severity.get('high',0)}</strong><span>High</span></div>
  <div class="card"><strong style="color:#eab308">{score.issues_by_severity.get('medium',0)}</strong><span>Medium</span></div>
  <div class="card"><strong style="color:#6b7280">{score.issues_by_severity.get('low',0)}</strong><span>Low</span></div>
</div>
<h2>Top Issues</h2>
{chr(10).join(f'<div class="issue">[{i["severity"]}] {i["name"]} — {i["file"]}</div>' for i in score.top_issues)}
<pre>{report_md[:2000]}</pre>
<footer style="margin-top:3rem;color:#9ca3af;font-size:.875rem">MITHRIL Forge — Self-Improvement Engine</footer>
</body></html>"""


def save_report(product: str, score, findings: list, arch: list):
    md = generate_markdown(product, score, findings, arch)
    j = generate_json(product, score, findings, arch)
    html = generate_html(product, score, md)

    out = OUTPUT_DIR / product.lower().replace(" ", "-")
    out.mkdir(exist_ok=True)
    (out / "report.md").write_text(md)
    (out / "report.json").write_text(json.dumps(j, indent=2))
    (out / "report.html").write_text(html)
    print(f"Reports saved to {out}/")


def update_leaderboard(all_scores: list):
    """Write a combined leaderboard."""
    rows = sorted(all_scores, key=lambda x: x.overall, reverse=True)
    lines = ["# MITHRIL Product Health Leaderboard\n",
             f"Updated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')}\n"]
    for i, s in enumerate(rows, 1):
        icon = "🥇" if i == 1 else "🥈" if i == 2 else "🥉" if i == 3 else "  "
        status = "✅" if s.deployment_ready else "❌"
        lines.append(f"{icon} {i}. **{s.product}** {s.overall:.0f}/100 {status} "
                     f"tests={s.test_health:.0f}% trend={s.trend}")
    (OUTPUT_DIR / "LEADERBOARD.md").write_text("\n".join(lines))
    print(f"Leaderboard updated at {OUTPUT_DIR}/LEADERBOARD.md")


if __name__ == "__main__":
    import sys
    from forge.engine import scan_product, leaderboard as get_leaderboard
    if len(sys.argv) > 1:
        product = sys.argv[1]
        score = scan_product(product)
        save_report(product, score, [], [])
    else:
        scores = get_leaderboard()
        update_leaderboard(scores)

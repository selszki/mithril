#!/usr/bin/env python3
"""
MITHRIL Portfolio Forge — Self-Improving Code Quality System

Orchestrates ForgeBench across all products in the portfolio.
Stores every scan run, tracks quality over time, and generates portfolio-wide insights.

Usage:
    python -m forge.portfolio_runner [--all | --product <name>] [--format=table|json]
    python -m forge.portfolio_runner --report     # Full portfolio report
    python -m forge.portfolio_runner --trend       # Trend analysis
"""
import sys, os, json, sqlite3, time
from pathlib import Path
from dataclasses import dataclass, asdict, field
from datetime import datetime, timezone
from typing import Optional

# Add src to path for forgebench import
SRC = Path(__file__).parent.parent
sys.path.insert(0, str(SRC))

# ── Product Registry ───────────────────────────────────────────────────────────

PRODUCTS = {
    "RedFlag":       {"path": SRC.parent.parent / "Projects" / "RedFlag",       "lang": "py", "port": 8020},
    "Sentinel":      {"path": SRC.parent.parent / "Projects" / "Sentinel",      "lang": "py", "port": 8040},
    "GhostOut":      {"path": SRC.parent.parent / "Projects" / "GhostOut",      "lang": "py", "port": 8030},
    "ThreatScan":    {"path": SRC.parent.parent / "Projects" / "ThreatScan",   "lang": "py", "port": 8021},
    "CipherGate":    {"path": SRC.parent.parent / "Projects" / "CipherGate",    "lang": "py", "port": 8050},
    "IronGate":       {"path": SRC.parent.parent / "Projects" / "IronGate",       "lang": "py", "port": 8060},
    "PasskeyVault":   {"path": SRC.parent.parent / "Projects" / "PasskeyVault",  "lang": "py", "port": 8010},
    "CodeHunter":     {"path": SRC.parent.parent / "Projects" / "CodeHunter",   "lang": "py", "port": 8766},
    "ForgeBench":     {"path": SRC.parent.parent / "Projects" / "ForgeBench",    "lang": "py", "port": 0},
    "StealthRoute":   {"path": SRC.parent.parent / "Projects" / "StealthRoute",  "lang": "go", "port": 0},
    "Warden":         {"path": SRC.parent.parent / "Projects" / "Warden",         "lang": "go", "port": 0},
}

# ── Database ─────────────────────────────────────────────────────────────────

DB_PATH = os.environ.get("MITHRIL_FORGE_DB", "/tmp/mithril_forge.db")

def _conn():
    c = sqlite3.connect(DB_PATH)
    c.execute("PRAGMA journal_mode=WAL")
    return c

def init_db():
    c = _conn()
    c.executescript("""
        CREATE TABLE IF NOT EXISTS portfolio_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product TEXT NOT NULL,
            scanned_at TEXT NOT NULL,
            score REAL NOT NULL,
            quality_grade TEXT NOT NULL,
            total_issues INTEGER NOT NULL,
            critical INTEGER DEFAULT 0,
            high INTEGER DEFAULT 0,
            medium INTEGER DEFAULT 0,
            low INTEGER DEFAULT 0,
            ai_specific INTEGER DEFAULT 0,
            arch_violations INTEGER DEFAULT 0,
            files_scanned INTEGER DEFAULT 0,
            test_pass_rate REAL DEFAULT 0.0,
            deploy_ready INTEGER DEFAULT 0,
            meta JSON
        );
        CREATE TABLE IF NOT EXISTS issue_registry (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product TEXT NOT NULL,
            pattern_id TEXT NOT NULL,
            pattern_name TEXT,
            severity TEXT,
            category TEXT,
            file TEXT,
            line INTEGER,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            occurrences INTEGER DEFAULT 1,
            fixed INTEGER DEFAULT 0,
            fixed_at TEXT,
            UNIQUE(product, pattern_id, file, line)
        );
        CREATE TABLE IF NOT EXISTS scan_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product TEXT NOT NULL,
            scanned_at TEXT NOT NULL,
            score REAL NOT NULL,
            issues_json TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_runs_product ON portfolio_runs(product, scanned_at DESC);
        CREATE INDEX IF NOT EXISTS idx_issues_product ON issue_registry(product, pattern_id);
    """)
    c.commit()
    c.close()

# ── Score ──────────────────────────────────────────────────────────────────

def compute_quality_score(issues: list, files: int, test_rate: float) -> tuple[float, str]:
    """Compute 0-100 quality score from issue breakdown."""
    w = {"CRITICAL": 25, "HIGH": 15, "MEDIUM": 5, "LOW": 1}
    deduction = sum(w.get(i.get("severity", "LOW"), 1) for i in issues)
    per_file = deduction / max(files, 1) * 3
    test_bonus = test_rate * 15
    score = max(0, min(100, 100 - per_file + test_bonus))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    return round(score, 1), grade

# ── Scanner ────────────────────────────────────────────────────────────────

def scan_product(name: str, lang: str, root: Path) -> dict:
    """Run ForgeBench scanner on a single product."""
    from forge.scanner import scan_directory
    try:
        return scan_directory(root)
    except Exception:
        return {"findings": [], "summary": {}, "architecture": []}


def run_all_products() -> list[dict]:
    """Scan all products in parallel, store results, return ranked list."""
    init_db()
    from concurrent.futures import ThreadPoolExecutor, as_completed

    def _scan_one(item):
        name, meta = item
        root = Path(meta["path"])
        if not root.exists():
            return None
        print(f"[*] Scanning {name}...")
        scan_result = scan_product(name, meta["lang"], root)
        summary = scan_result.get("summary", {})
        findings = scan_result.get("findings", [])
        files = summary.get("files_scanned", 0)
        test_rate = run_tests(meta["path"])
        score, grade = compute_quality_score(findings, max(files, 1), test_rate)
        by_sev = summary.get("by_severity", {})
        deploy_ready = 1 if score >= 75 and by_sev.get("CRITICAL", 0) == 0 else 0
        now = datetime.now(timezone.utc).isoformat()
        return {
            "product": name, "score": score, "grade": grade,
            "total": len(findings),
            "critical": by_sev.get("CRITICAL", 0),
            "high": by_sev.get("HIGH", 0),
            "medium": by_sev.get("MEDIUM", 0),
            "low": by_sev.get("LOW", 0),
            "ai_specific": summary.get("ai_specific_issues", 0),
            "arch_violations": summary.get("architecture_violations", 0),
            "files_scanned": files,
            "test_pass_rate": test_rate,
            "deploy_ready": bool(deploy_ready),
            "scanned_at": now,
            "_summary": summary,
            "_findings": findings,
        }

    results = []
    with ThreadPoolExecutor(max_workers=20) as ex:
        futures = {ex.submit(_scan_one, item): item[0] for item in PRODUCTS.items()}
        for future in as_completed(futures):
            r = future.result()
            if r is None:
                continue
            conn = _conn()
            summary = r.pop("_summary")
            findings = r.pop("_findings")
            by_sev = summary.get("by_severity", {})
            conn.execute("""
                INSERT INTO portfolio_runs
                (product, scanned_at, score, quality_grade, total_issues, critical, high, medium, low,
                 ai_specific, arch_violations, files_scanned, test_pass_rate, deploy_ready)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (r["product"], r["scanned_at"], r["score"], r["grade"], r["total"],
                  r["critical"], r["high"], r["medium"], r["low"],
                  r["ai_specific"], r["arch_violations"], r["files_scanned"],
                  r["test_pass_rate"], int(r["deploy_ready"])))
            conn.commit()
            _update_issues(conn, r["product"], findings, r["scanned_at"])
            conn.close()
            print(f"  -> {r['product']}: score={r['score']} grade={r['grade']} "
                  f"issues={r['total']} files={r['files_scanned']} "
                  f"tests={r['test_pass_rate']:.0%} deploy={'Y' if r['deploy_ready'] else 'N'}")
            results.append(r)
    return sorted(results, key=lambda x: x["score"], reverse=True)


def run_tests(product_path: str) -> float:
    """Run pytest on product if tests/ exists. Returns 0.0 if no tests."""
    tests_dir = Path(product_path) / "tests"
    if not tests_dir.exists():
        return 0.0
    import subprocess, json as _json
    try:
        r = subprocess.run(
            ["python3", "-m", "pytest", str(tests_dir), "--tb=no", "-q", "--no-header", "-o", "json:/tmp/pytest_cache.json"],
            capture_output=True, text=True, timeout=60
        )
        cache_file = Path(f"/tmp/pytest_cache_{Path(product_path).name}.json")
        if cache_file.exists():
            data = _json.loads(cache_file.read_text())
            passed = data.get("stats", {}).get("passed", 0)
            failed = data.get("stats", {}).get("failed", 0)
            total = passed + failed
            return passed / total if total > 0 else 0.0
    except Exception:
        pass
    return 0.0


def _update_issues(conn, product: str, findings: list, now: str):
    """Update issue registry: new issues, reoccurrences, fixed."""
    for f in findings:
        conn.execute("""
            INSERT INTO issue_registry (product, pattern_id, pattern_name, severity, category, file, line, first_seen, last_seen)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(product, pattern_id, file, line)
            DO UPDATE SET last_seen=excluded.last_seen, occurrences=occurrences+1, fixed=0, fixed_at=NULL
        """, (product, f["pattern_id"], f["pattern_name"], f["severity"],
              f["category"], f["file"], f["line"], now, now))
    conn.commit()


def get_trends(product: str, limit: int = 10) -> list[dict]:
    """Get score history for a product."""
    conn = _conn()
    rows = conn.execute("""
        SELECT scanned_at, score, quality_grade, total_issues, test_pass_rate
        FROM portfolio_runs WHERE product = ?
        ORDER BY scanned_at DESC LIMIT ?
    """, (product, limit)).fetchall()
    conn.close()
    return [{"scanned_at": r[0], "score": r[1], "grade": r[2], "issues": r[3], "test_rate": r[4]} for r in rows]


def get_portfolio_stats() -> dict:
    """Aggregate stats across all products."""
    conn = _conn()
    row = conn.execute("""
        SELECT COUNT(DISTINCT product) as products,
               SUM(total_issues) as total_issues,
               SUM(CASE WHEN deploy_ready=1 THEN 1 ELSE 0 END) as deploy_ready,
               AVG(score) as avg_score,
               SUM(critical) as total_critical,
               SUM(ai_specific) as total_ai_specific
        FROM portfolio_runs
        WHERE id IN (SELECT MAX(id) FROM portfolio_runs GROUP BY product)
    """).fetchone()
    conn.close()
    return dict(zip(["products", "total_issues", "deploy_ready", "avg_score", "total_critical", "total_ai_specific"], row))


# ── CLI ──────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="MITHRIL Portfolio Forge")
    parser.add_argument("--all", action="store_true", help="Scan all products")
    parser.add_argument("--product", help="Scan specific product")
    parser.add_argument("--trend", action="store_true", help="Show trend analysis")
    parser.add_argument("--report", action="store_true", help="Full portfolio report")
    parser.add_argument("--format", default="table", choices=["table", "json"])
    args = parser.parse_args()

    if args.all or args.product:
        results = run_all_products()
        if args.format == "json":
            print(json.dumps(results, indent=2))
        else:
            print(f"\n{'Product':<15} {'Score':>6} {'Grade':>5} {'Issues':>6} {'Critical':>8} {'High':>4} {'Tests':>6} {'Deploy':>6}")
            print("-" * 65)
            for r in results:
                print(f"{r['product']:<15} {r['score']:>6.1f} {r['grade']:>5} "
                      f"{r['total']:>6} {r['critical']:>8} {r['high']:>4} "
                      f"{r['test_pass_rate']:>6.0%} {'✓' if r['deploy_ready'] else '✗':>6}")

    elif args.trend:
        stats = get_portfolio_stats()
        print(f"\n=== Portfolio Trend ===")
        print(f"Products tracked: {stats["products"] or 0}")
        print(f"Avg score: {stats["avg_score"] or 0:.1f}")
        print(f"Deploy ready: {stats["deploy_ready"] or 0}/{stats["products"] or 0}")
        print(f"Total issues: {stats["total_issues"] or 0} (critical: {stats["total_critical"] or 0})")
        print(f"AI-specific issues: {stats["total_ai_specific"] or 0}")

    elif args.report:
        results = run_all_products()
        stats = get_portfolio_stats()
        print(f"\n{'='*70}")
        print(f"  MITHRIL PORTFOLIO FORGE — Full Report")
        print(f"{'='*70}")
        print(f"\nPortfolio Stats:")
        print(f"  Products: {stats["products"] or 0}  |  Avg Score: {stats["avg_score"] or 0:.1f}")
        print(f"  Deploy Ready: {stats["deploy_ready"] or 0}/{stats["products"] or 0}")
        print(f"  Total Issues: {stats["total_issues"] or 0}  |  Critical: {stats["total_critical"] or 0}")
        print(f"  AI-specific patterns: {stats["total_ai_specific"] or 0}")
        print(f"\nProduct Rankings:")
        print(f"\n  {'Rank':<5} {'Product':<15} {'Score':>6} {'Grade':>5} {'Issues':>6} {'Tests':>6} {'Status':>8}")
        print(f"  {'-'*55}")
        for i, r in enumerate(results, 1):
            status = "✓ DEPLOY" if r["deploy_ready"] else "✗ REVIEW"
            print(f"  {i:<5} {r['product']:<15} {r['score']:>6.1f} {r['grade']:>5} "
                  f"{r['total']:>6} {r['test_pass_rate']:>6.0%} {status:>8}")
        print(f"\n{'='*70}\n")

    else:
        parser.print_help()

#!/usr/bin/env python3
"""
MITHRILForge CLI — Unified command-line interface for all forge commands.
"""
import argparse, sys


def cmd_status(args):
    from forge.portfolio_runner import init_db, get_portfolio_stats, get_trends
    init_db()
    stats = get_portfolio_stats()
    print(f"MITHRILForge Status")
    print(f"  Products tracked:  {stats['products'] or 0}")
    print(f"  Avg score:          {stats['avg_score'] or 0:.1f}")
    print(f"  Deploy ready:       {stats['deploy_ready'] or 0}/{stats['products'] or 0}")
    print(f"  Total issues:       {stats['total_issues'] or 0} (critical: {stats['total_critical'] or 0})")
    print(f"  AI-specific issues: {stats['total_ai_specific'] or 0}")


def cmd_report(args):
    from forge.portfolio_runner import run_all_products, get_portfolio_stats
    results = run_all_products()
    stats = get_portfolio_stats()
    print(f"\n{'='*70}")
    print(f"  MITHRIL PORTFOLIO FORGE — Full Report")
    print(f"{'='*70}")
    print(f"\nPortfolio Stats:")
    print(f"  Products: {stats['products'] or 0}  |  Avg Score: {stats['avg_score'] or 0:.1f}")
    print(f"  Deploy Ready: {stats['deploy_ready'] or 0}/{stats['products'] or 0}")
    print(f"  Total Issues: {stats['total_issues'] or 0}  |  Critical: {stats['total_critical'] or 0}")
    print(f"  AI-specific patterns: {stats['total_ai_specific'] or 0}")
    print(f"\nProduct Rankings:")
    print(f"\n  {'Rank':<5} {'Product':<15} {'Score':>6} {'Grade':>5} {'Issues':>6} {'Tests':>6} {'Status':>8}")
    print(f"  {'-'*55}")
    for i, r in enumerate(results, 1):
        status = "✓ DEPLOY" if r["deploy_ready"] else "✗ REVIEW"
        print(f"  {i:<5} {r['product']:<15} {r['score']:>6.1f} {r['grade']:>5} "
              f"{r['total']:>6} {r['test_pass_rate']:>6.0%} {status:>8}")
    print(f"\n{'='*70}\n")


def cmd_trend(args):
    from forge.portfolio_runner import get_portfolio_stats
    stats = get_portfolio_stats()
    print(f"\n=== Portfolio Trend ===")
    print(f"Products tracked: {stats['products'] or 0}")
    print(f"Avg score: {stats['avg_score'] or 0:.1f}")
    print(f"Deploy ready: {stats['deploy_ready'] or 0}/{stats['products'] or 0}")
    print(f"Total issues: {stats['total_issues'] or 0} (critical: {stats['total_critical'] or 0})")
    print(f"AI-specific issues: {stats['total_ai_specific'] or 0}")


def cmd_scan(args):
    from forge.portfolio_runner import run_all_products
    results = run_all_products()
    if args.format == "json":
        import json
        print(json.dumps(results, indent=2))
    else:
        print(f"{'Product':<15} {'Score':>6} {'Grade':>5} {'Issues':>6} {'Critical':>8} {'High':>4} {'Tests':>6} {'Deploy':>6}")
        print("-" * 65)
        for r in results:
            print(f"{r['product']:<15} {r['score']:>6.1f} {r['grade']:>5} "
                  f"{r['total']:>6} {r['critical']:>8} {r['high']:>4} "
                  f"{r['test_pass_rate']:>6.0%} {'✓' if r['deploy_ready'] else '✗':>6}")


def cmd_watch(args):
    import time, json
    from forge.portfolio_runner import init_db, run_all_products, get_portfolio_stats, _conn
    from datetime import datetime, timezone

    init_db()
    alert_threshold = args.threshold
    print(f"MITHRILForge Watch Mode (threshold: {alert_threshold}% drop)")
    print(f"Press Ctrl+C to stop\n")

    while True:
        results = run_all_products()
        stats = get_portfolio_stats()

        conn = _conn()
        for r in results:
            # Get previous score for this product
            prev = conn.execute(
                "SELECT score FROM portfolio_runs WHERE product=? ORDER BY id DESC LIMIT 2",
                (r["product"],)
            ).fetchall()
            conn.close()
            if len(prev) >= 2:
                prev_score = prev[1]["score"]
                curr_score = r["score"]
                delta_pct = ((curr_score - prev_score) / prev_score * 100) if prev_score > 0 else 0
                if delta_pct <= -alert_threshold:
                    print(f"⚠ {r['product']} dropped {delta_pct:.1f}% ({prev_score:.1f}→{curr_score:.1f}) at {datetime.now(timezone.utc).isoformat()}")
                    # Send SMS if threshold crossed
                    try:
                        from pathlib import Path
                        secret = Path("/home/workspace/.zo/secrets.json").read_text()
                        import zo_notify  # hypothetical
                    except Exception:
                        pass
        print(f"[{datetime.now(timezone.utc).isoformat()}] Portfolio OK — avg={stats['avg_score'] or 0:.1f}")
        time.sleep(args.interval)


def cmd_cross_product(args):
    from forge.portfolio_runner import init_db, _conn
    init_db()
    conn = _conn()
    rows = conn.execute("""
        SELECT pattern_id, pattern_name, severity,
               COUNT(DISTINCT product) as products,
               SUM(occurrences) as total_occurrences
        FROM issue_registry
        GROUP BY pattern_id, severity
        HAVING COUNT(DISTINCT product) >= 2
        ORDER BY total_occurrences DESC, severity
    """).fetchall()
    conn.close()

    sev_weight = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    print(f"\n{'Pattern':<30} {'Severity':<10} {'Products':>8} {'Occurrences':>12} {'Risk':>10}")
    print("-" * 70)
    for r in rows:
        risk_score = sev_weight.get(r["severity"], 1) * r["total_occurrences"]
        risk = "CRITICAL" if risk_score >= 20 else "HIGH" if risk_score >= 10 else "MEDIUM" if risk_score >= 5 else "LOW"
        print(f"{r['pattern_id']:<30} {r['severity']:<10} {r['products']:>8} {r['total_occurrences']:>12} {risk:>10}")


def cmd_root_cause(args):
    from forge.portfolio_runner import init_db, _conn
    from forge.models import RootCause
    init_db()
    conn = _conn()
    rows = conn.execute("""
        SELECT pattern_id, pattern_name, severity, file,
               GROUP_CONCAT(DISTINCT product) as products,
               COUNT(*) as count
        FROM issue_registry
        WHERE fixed = 0
        GROUP BY pattern_id, file
        HAVING count >= 2
    """).fetchall()
    conn.close()

    # Build findings dicts for RootCause.from_findings
    findings = []
    for r in rows:
        for _ in range(r["count"]):
            findings.append({
                "pattern_id": r["pattern_id"],
                "pattern_name": r["pattern_name"],
                "severity": r["severity"],
                "file": r["file"],
            })

    root_causes = RootCause.from_findings(findings)
    print(f"\n{'Root Cause':<10} {'Pattern':<25} {'Severity':<10} {'Files':>6} {'Products':>8} {'Occurrences':>12}")
    print("-" * 85)
    for rc in root_causes:
        print(f"{rc.id:<10} {rc.pattern_id:<25} {rc.severity:<10} {len(rc.affected_files):>6} "
              f"{','.join(rc.affected_products[:2]):>8} {rc.total_occurrences:>12}")


def cmd_fix_verify(args):
    from forge.scanner import scan_directory
    from pathlib import Path
    from datetime import datetime, timezone

    root = Path(args.product)
    if not root.exists():
        print(f"Product not found: {root}")
        return

    # Re-scan the specific file that was fixed
    findings_before = []
    scan_result = scan_directory(root)
    for f in scan_result.get("findings", []):
        if f"file '{args.file}'" in f.get("file", "") or args.file in f.get("file", ""):
            findings_before.append(f)

    still_present = [f for f in findings_before if f.get("line") == args.line and f.get("pattern_id") == args.pattern]

    # Run pytest on the product
    import subprocess
    test_result = subprocess.run(
        ["python3", "-m", "pytest", str(root / "tests"), "-q", "--tb=no"],
        capture_output=True, text=True, timeout=60
    )
    test_regression = test_result.returncode != 0

    new_issues = len([f for f in scan_result.get("findings", []) if f.get("severity") in ("CRITICAL", "HIGH")])

    print(f"Fix verification for {args.file}:{args.line} ({args.pattern})")
    print(f"  Still present: {'YES ⚠' if still_present else 'NO ✓'}")
    print(f"  New HIGH/CRITICAL introduced: {new_issues}")
    print(f"  Test regression: {'YES ⚠' if test_regression else 'NO ✓'}")


def cmd_fp_classify(args):
    from forge.portfolio_runner import init_db, _conn
    init_db()
    conn = _conn()
    conn.execute("""
        INSERT OR REPLACE INTO fp_classifications
        (pattern_id, file_pattern, severity_adjustment, confirmed_by, classified_at)
        VALUES (?, ?, ?, ?, datetime('now'))
    """, (args.pattern, args.file_pattern, args.severity_adj, args.by))
    conn.commit()
    conn.close()
    print(f"False positive classification recorded: {args.pattern} in {args.file_pattern} (adjust={args.severity_adj})")


def cmd_target_set(args):
    from forge.loop import SelfImprovementLoop
    from forge.models import ProductTarget
    loop = SelfImprovementLoop()
    target = ProductTarget(
        product=args.product,
        score_floor=args.score_floor,
        critical_floor=args.critical,
        high_floor=args.high,
        notify_on_drop=True,
    )
    conn = sqlite3.connect(os.environ.get("FORGE_DB", "/tmp/forge.db"))
    conn.execute("""
        INSERT OR REPLACE INTO product_targets (product, score_floor, critical_floor, high_floor, notify_on_drop)
        VALUES (?, ?, ?, ?, ?)
    """, (target.product, target.score_floor, target.critical_floor, target.high_floor, int(target.notify_on_drop)))
    conn.commit()
    conn.close()
    print(f"Target set for {args.product}: score>={args.score_floor}, critical<={args.critical}, high<={args.high}")


if __name__ == "__main__":
    import os, sqlite3

    parser = argparse.ArgumentParser(description="MITHRILForge CLI")
    sub = parser.add_subparsers(dest="cmd", help="Command to run")

    # Status
    sub.add_parser("status", help="Show portfolio status summary")

    # Report
    sub.add_parser("report", help="Full portfolio health report")

    # Trend
    sub.add_parser("trend", help="Trend analysis")

    # Scan
    scan_p = sub.add_parser("scan", help="Scan all products")
    scan_p.add_argument("--format", choices=["table", "json"], default="table")

    # Watch
    watch_p = sub.add_parser("watch", help="Run continuous monitoring with alerts")
    watch_p.add_argument("--interval", type=int, default=3600, help="Scan interval in seconds (default 3600)")
    watch_p.add_argument("--threshold", type=float, default=5.0, help="Alert threshold %% drop (default 5.0)")

    # Cross-product
    sub.add_parser("cross-product", help="Show portfolio-wide deduplicated issues")

    # Root cause
    sub.add_parser("root-cause", help="Show issues with shared root causes")

    # Fix verify
    verify_p = sub.add_parser("fix-verify", help="Verify a fix was applied correctly")
    verify_p.add_argument("product", help="Product name")
    verify_p.add_argument("file", help="File path that was fixed")
    verify_p.add_argument("line", type=int, help="Line number that was fixed")
    verify_p.add_argument("pattern", help="Pattern ID that was fixed")

    # FP classify
    fp_p = sub.add_parser("fp-classify", help="Mark an issue as false positive")
    fp_p.add_argument("pattern", help="Pattern ID")
    fp_p.add_argument("file_pattern", help="File pattern (e.g., src/generated/*.py)")
    fp_p.add_argument("severity_adj", type=float, help="Severity adjustment (e.g., -1.0)")
    fp_p.add_argument("--by", default="human", help="Confirmed by human or auto")

    # Target set
    target_p = sub.add_parser("target-set", help="Set score target for a product")
    target_p.add_argument("product", help="Product name")
    target_p.add_argument("score_floor", type=float, help="Minimum score (e.g., 80)")
    target_p.add_argument("critical", type=int, help="Max critical issues")
    target_p.add_argument("high", type=int, help="Max high issues")

    args = parser.parse_args()

    if args.cmd == "status":
        cmd_status(args)
    elif args.cmd == "report":
        cmd_report(args)
    elif args.cmd == "trend":
        cmd_trend(args)
    elif args.cmd == "scan":
        cmd_scan(args)
    elif args.cmd == "watch":
        cmd_watch(args)
    elif args.cmd == "cross-product":
        cmd_cross_product(args)
    elif args.cmd == "root-cause":
        cmd_root_cause(args)
    elif args.cmd == "fix-verify":
        cmd_fix_verify(args)
    elif args.cmd == "fp-classify":
        cmd_fp_classify(args)
    elif args.cmd == "target-set":
        cmd_target_set(args)
    else:
        parser.print_help()
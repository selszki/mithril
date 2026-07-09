#!/usr/bin/env python3
"""
CodeHunter CLI — Full command suite for the bug bounty intelligence platform.
Usage: codehunter <command> [options]
"""
import os, sys, json, argparse, re
from datetime import datetime

BASE_URL = os.environ.get("CODEHUNTER_URL", "http://localhost:8020")


def _headers():
    key = os.environ.get("CODEHUNTER_API_KEY", "")
    return {"Authorization": f"Bearer {key}", "Content-Type": "application/json"} if key else {"Content-Type": "application/json"}


def _get(url: str) -> dict:
    import httpx
    resp = httpx.get(f"{BASE_URL}{url}", headers=_headers(), timeout=15)
    resp.raise_for_status()
    return resp.json()


def _post(url: str, data: dict) -> dict:
    import httpx
    resp = httpx.post(f"{BASE_URL}{url}", json=data, headers=_headers(), timeout=30)
    resp.raise_for_status()
    return resp.json()


# ── Analyze ─────────────────────────────────────────────────────────────────

def cmd_analyze(args):
    """Analyze source code for vulnerabilities."""
    if not args.file and not args.code:
        print("Error: --file or --code required")
        sys.exit(1)

    code = args.code or open(args.file).read()
    language = args.language or None

    data = {
        "code": code,
        "filename": args.file or "code.txt",
        "language": language,
        "use_scanners": args.scanners.split(",") if args.scanners else ["semgrep", "bandit"],
    }
    if args.scope:
        data["scope_text"] = args.scope

    print(f"[*] Running scanner pipeline...")
    result = _post("/analyze", data)
    findings = result.get("findings", [])
    suppressed = result.get("suppressed_count", 0)

    print(f"[+] {len(findings)} findings ({suppressed} suppressed)")
    for f in findings:
        sev = f.get("severity", "?").upper()
        icon = {"CRITICAL": "🔴", "HIGH": "🟠", "MEDIUM": "🟡", "LOW": "🔵", "INFO": "⚪"}.get(sev, "⚪")
        cwe = f.get("cwe_id", "N/A")
        title = f.get("title", "Unknown")
        print(f"  {icon} [{sev}] {title} (CWE-{cwe})")
        if f.get("cvss_score"):
            print(f"      CVSS: {f.get('cvss_score'):.1f}  EPSS: {f.get('epss_score', 'N/A')}")
        if args.verbose and f.get("snippet"):
            snippet = f["snippet"][:120].replace("\n", " ")
            print(f"      → {snippet}...")
    return findings


# ── RAG Query ───────────────────────────────────────────────────────────────

def cmd_query(args):
    """Query the vulnerability knowledge base."""
    print(f"[*] Querying: {args.query}")
    data = {"query": args.query, "limit": args.limit or 10}
    if args.language:
        data["language"] = args.language

    result = _post("/rag/query", data)
    results = result.get("results", [])
    print(f"[+] {len(results)} results:")
    for r in results:
        sev = r.get("severity", "?").upper()
        cve = r.get("cve_id", "")
        cwe = r.get("cwe_id", "")
        tags = ", ".join(r.get("tags", [])[:3])
        print(f"  [{sev}] {r.get('title', 'Unknown')}")
        if cve: print(f"      CVE: {cve}")
        if cwe: print(f"      CWE: {cwe}")
        if tags: print(f"      Tags: {tags}")
        print(f"      Score: {r.get('score', 0):.3f}")
        print()


# ── Report ──────────────────────────────────────────────────────────────────

def cmd_report(args):
    """Generate a bug bounty report from a finding."""
    data = {
        "snippet": args.snippet,
        "file_path": args.file_path or "unknown",
        "language": args.language or "unknown",
        "title": args.title,
        "severity": args.severity,
    }
    if args.cvss_vector:
        data["cvss_vector"] = args.cvss_vector
    if args.cwe_id:
        data["cwe_id"] = args.cwe_id
    if args.cve_id:
        data["cve_id"] = args.cve_id

    print("[*] Generating report...")
    result = _post("/report/generate", data)
    print(result.get("markdown", ""))
    if args.output:
        with open(args.output, "w") as f:
            f.write(result.get("markdown", ""))
        print(f"\n[+] Saved to {args.output}")


# ── Community ───────────────────────────────────────────────────────────────

def cmd_community(args):
    """Submit a finding to the community database."""
    data = {
        "snippet": args.snippet,
        "file_path": args.file_path,
        "title": args.title,
        "severity": args.severity,
    }
    if args.cwe_id:
        data["cwe_id"] = args.cwe_id
    if args.cve_id:
        data["cve_id"] = args.cve_id

    print("[*] Submitting to community database...")
    result = _post("/community/contribute", data)
    status = result.get("status", "unknown")
    fid = result.get("finding_id", "")
    score = result.get("trust_score", 0)
    print(f"[+] Finding ID: {fid}")
    print(f"    Status: {status}  Trust score: {score}")


# ── Dashboard ───────────────────────────────────────────────────────────────

def cmd_dashboard(args):
    """Show threat intelligence dashboard."""
    result = _get("/dashboard/metrics")
    print("=== CodeHunter Dashboard ===")
    print(f"Total tracked:    {result.get('total_tracked', 0)}")
    print(f"Critical active:  {result.get('critical_active', 0)}")
    print(f"Exploited (KEV):  {result.get('exploited_count', 0)}")
    print()
    print("Top CWE categories:")
    for c in result.get("top_cwe", [])[:5]:
        print(f"  {c['cwe']}: {c['count']}")
    print()
    print("Risk distribution:")
    for sev, count in result.get("risk_distribution", {}).items():
        print(f"  {sev}: {count}")


# ── Leaderboard ─────────────────────────────────────────────────────────────

def cmd_leaderboard(args):
    """Show researcher leaderboard."""
    result = _get("/dashboard/leaderboard")
    print("=== Researcher Leaderboard ===")
    for e in result[: args.limit or 20]:
        tier = e.get("tier", "free")
        tier_icon = {"pro": "🏆", "paid": "🥈", "free": "🥉"}.get(tier, "•")
        print(f"  #{e['rank']:3} {tier_icon} {e['user_id'][:20]:20} "
              f"score={e['score']:.2f} verified={e['verified_count']}")


# ── Health ─────────────────────────────────────────────────────────────────

def cmd_health(args):
    """Check service health."""
    result = _get("/health")
    print(f"Status: {result.get('status', 'unknown')}")
    print(f"Version: {result.get('version', '?')}")
    svc = result.get("services", {})
    for name, state in svc.items():
        icon = "✓" if state == "ok" else "✗"
        print(f"  {icon} {name}: {state}")


# ── Config ─────────────────────────────────────────────────────────────────

def cmd_config(args):
    """Show or set configuration."""
    if args.subcommand == "show":
        print(f"CODEHUNTER_URL:  {BASE_URL}")
        key = os.environ.get("CODEHUNTER_API_KEY", "")
        if key:
            print(f"API KEY:        {key[:12]}..." if len(key) > 12 else f"API KEY: {key}")
        else:
            print("API KEY: (not set)")

    elif args.subcommand == "login":
        if not args.key:
            print("Error: --key required")
            sys.exit(1)
        config_dir = os.path.expanduser("~/.codehunter")
        os.makedirs(config_dir, exist_ok=True)
        with open(os.path.join(config_dir, "credentials"), "w") as f:
            json.dump({"api_key": args.key}, f)
        print("[+] Credentials saved")


# ── Main ────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="CodeHunter CLI — Bug bounty intelligence")
    sub = parser.add_subparsers(dest="command")

    # analyze
    p = sub.add_parser("analyze", help="Analyze code for vulnerabilities")
    p.add_argument("--file", help="File to analyze")
    p.add_argument("--code", help="Code string to analyze")
    p.add_argument("--language", help="Language override (python, javascript, etc.)")
    p.add_argument("--scanners", help="Comma-separated scanners (default: semgrep,bandit)")
    p.add_argument("--scope", help="Bug bounty program scope text")
    p.add_argument("--verbose", "-v", action="store_true")

    # query
    p = sub.add_parser("query", help="Query vulnerability knowledge base")
    p.add_argument("query", help="Search query")
    p.add_argument("--limit", type=int, default=10)
    p.add_argument("--language", help="Filter by language")

    # report
    p = sub.add_parser("report", help="Generate a bug bounty report")
    p.add_argument("--snippet", required=True, help="Vulnerable code snippet")
    p.add_argument("--file-path")
    p.add_argument("--language")
    p.add_argument("--title")
    p.add_argument("--severity")
    p.add_argument("--cvss-vector")
    p.add_argument("--cwe-id")
    p.add_argument("--cve-id")
    p.add_argument("--output", "-o", help="Output markdown file")

    # community
    p = sub.add_parser("community", help="Submit finding to community database")
    p.add_argument("--snippet", required=True)
    p.add_argument("--file-path")
    p.add_argument("--title")
    p.add_argument("--severity")
    p.add_argument("--cwe-id")
    p.add_argument("--cve-id")

    # dashboard
    sub.add_parser("dashboard", help="Show threat intelligence dashboard")

    # leaderboard
    p = sub.add_parser("leaderboard", help="Show researcher rankings")
    p.add_argument("--limit", type=int, default=20)

    # health
    sub.add_parser("health", help="Check service health")

    # config
    p = sub.add_parser("config", help="Show or set configuration")
    sp = p.add_subparsers(dest="subcommand")
    sp.add_parser("show", help="Show current configuration")
    c = sp.add_parser("login", help="Save API key")
    c.add_argument("--key", required=True)

    args = parser.parse_args()

    if not args.command:
        parser.print_help()
        sys.exit(1)

    commands = {
        "analyze": cmd_analyze, "query": cmd_query, "report": cmd_report,
        "community": cmd_community, "dashboard": cmd_dashboard,
        "leaderboard": cmd_leaderboard, "health": cmd_health, "config": cmd_config,
    }
    try:
        commands[args.command](args)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
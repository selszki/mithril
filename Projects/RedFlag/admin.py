#!/usr/bin/env python3
"""
RedFlag Admin CLI — Command-line administration tool for RedFlag Agent Observer.
Manages agents, reference DB, alerts, regression reports, and the leaderboard.

Usage:
    PYTHONPATH=src python admin.py agents list
    PYTHONPATH=src python admin.py agents register --name claude-code --owner chris@example.com --language python
    PYTHONPATH=src python admin.py agents history <agent_id> [--limit 20]
    PYTHONPATH=src python admin.py alerts list [--status unresolved] [--limit 50]
    PYTHONPATH=src python admin.py alerts resolve <alert_id>
    PYTHONPATH=src python admin.py reference stats
    PYTHONPATH=src python admin.py reference rebuild
    PYTHONPATH=src python admin.py regression report <agent_id> [--window 5]
    PYTHONPATH=src python admin.py leaderboard [--limit 20] [--window 10]
"""
import sys, os, argparse, json, time
from datetime import datetime, timezone

# Ensure src/ is on path for all imports
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

from agent_registry import (
    list_agents, get_agent, register_agent, deregister_agent,
    get_agent_score_trend, detect_regression, get_agent_leaderboard,
    get_agent_avg_scores, get_dormant_agents,
    AgentRegisterRequest, AgentStatus,
)
from monitor.alerter import get_unresolved_alerts, mark_resolved, get_alert_summary
from monitor.scheduler import init_db
from codereview.reference_db.indexer import build_index
from codereview.reference_db.chroma_store import ChromaStore

# Ensure all DB tables exist before running any command
init_db()


def _format_ts(ts) -> str:
    if not ts:
        return "never"
    if isinstance(ts, str):
        return ts[:19]
    return ts.isoformat()[:19]


def _bold(s) -> str:
    return f"\033[1m{s}\033[0m"


def _color_score(score: float) -> str:
    if score >= 80:
        return f"\033[92m{score:.0f}\033[0m"  # green
    elif score >= 60:
        return f"\033[93m{score:.0f}\033[0m"  # yellow
    elif score >= 40:
        return f"\033[33m{score:.0f}\033[0m"  # orange
    else:
        return f"\033[91m{score:.0f}\033[0m"  # red


def cmd_agents_list(args):
    agents = list_agents(AgentStatus(args.status) if args.status else None)
    if not agents:
        print("No agents registered.")
        return
    print(f"\n{_bold('Registered Agents')}")
    print(f"{'Name':<28} {'Language':<12} {'Status':<10} {'Last Heartbeat':<20} {'Threshold':<10}")
    print("-" * 85)
    for a in agents:
        print(f"{a.name:<28} {a.language:<12} {a.status.value:<10} "
              f"{_format_ts(a.last_heartbeat):<20} {a.review_threshold:<10.0f}")
    print(f"\n{len(agents)} agent(s)")


def cmd_agents_register(args):
    req = AgentRegisterRequest(
        name=args.name,
        owner_email=args.owner,
        language=args.language,
        framework=args.framework,
        capabilities=args.capabilities or [],
        tags=args.tags or [],
        review_threshold=args.threshold or 60.0,
    )
    agent = register_agent(req)
    print(f"\n{_bold('Agent Registered')}")
    print(f"  ID:              {agent.id}")
    print(f"  Name:            {agent.name}")
    print(f"  Language:        {agent.language}")
    print(f"  Framework:       {agent.framework or 'n/a'}")
    print(f"  Review Threshold:{agent.review_threshold}")
    print(f"  Capabilities:    {', '.join(agent.capabilities) or 'none'}")
    print(f"  Tags:            {', '.join(agent.tags) or 'none'}")
    print(f"\nNOTE: Store the agent ID — it is required for the agent to authenticate.")
    print(f"  Agent secret used for auth: check REDFLAG_ADMIN_SECRET env var.")


def cmd_agents_history(args):
    trend = get_agent_score_trend(args.agent_id, limit=args.limit)
    if not trend:
        print(f"No history for agent {args.agent_id[:8]}.")
        return
    agent = get_agent(args.agent_id)
    print(f"\n{_bold(f'Score History: {agent.name if agent else args.agent_id[:8]}')}")
    print(f"{'When':<22} {'Commit':<12} {'File':<24} {'Score':<8} {'Security'}")
    print("-" * 75)
    for entry in trend:
        commit = (entry.get("commit_hash") or "—")[:10]
        fp = (entry.get("file_path") or "—")[:22]
        score = _color_score(entry["score"])
        sec = _color_score(entry.get("security_score") or 0)
        when = entry["created_at"][:19]
        print(f"{when:<22} {commit:<12} {fp:<24} {score:<8} {sec}")
    print(f"\n{len(trend)} commit(s)")


def cmd_agents_trend(args):
    result = detect_regression(args.agent_id, window_size=args.window, score_delta_threshold=args.delta)
    agent = get_agent(args.agent_id)
    name = agent.name if agent else args.agent_id[:8]
    print(f"\n{_bold(f'Regression Analysis: {name}')}")
    print(f"  Window size:          {args.window} commits")
    print(f"  Delta threshold:       {args.delta} pts")
    print(f"  Previous score:       {result.previous_score}")
    print(f"  Current score:        {_color_score(result.current_score)}")
    print(f"  Score delta:          {result.score_delta:+.1f}")
    print(f"  Streak direction:     {result.streak_direction}")
    print(f"  Streak length:         {result.streak_length}x")
    print(f"  Regression detected:   {result.regression_detected}")
    if result.commit_history:
        print(f"\n  Commit history (oldest→newest):")
        for i, c in enumerate(result.commit_history, 1):
            delta = ""
            if i > 1:
                prev = result.commit_history[i-2]["score"]
                delta = f" ({c['score']-prev:+.0f})"
            print(f"    {c['score']:.0f}{delta}")


def cmd_alerts_list(args):
    from monitor.alerter import get_unresolved_alerts
    alerts = get_unresolved_alerts(limit=args.limit)
    if not alerts:
        print("No unresolved alerts.")
        return
    print(f"\n{_bold('Alerts')}")
    print(f"{'ID':<6} {'Severity':<10} {'Type':<38} {'Findings':<8} {'Created'}")
    print("-" * 80)
    for a in alerts[:args.limit]:
        print(f"{a['id']:<6} {a['severity']:<10} {a['alert_type']:<38} {a['findings']:<8} {a['created_at'][:19]}")
    print(f"\n{len(alerts)} alert(s)")


def cmd_alerts_resolve(args):
    result = mark_resolved(args.alert_id)
    print(f"Alert {args.alert_id}: {'resolved' if result else 'not found'}")


def cmd_reference_stats(args):
    store = ChromaStore()
    stats = store.get_stats()
    print(f"\n{_bold('Reference DB Stats')}")
    print(f"  Total patterns:    {stats['total_patterns']}")
    print(f"  By language:       {json.dumps(stats.get('by_language', {}), indent=6)}")
    print(f"  By pattern type:   {json.dumps(stats.get('by_pattern_type', {}), indent=6)}")
    print(f"  Avg quality score: {stats.get('average_quality_score', 'n/a')}")
    print(f"  Last indexed:      {stats.get('last_indexed', 'n/a')}")


def cmd_reference_rebuild(args):
    print("Building reference index (this may take a minute)...")
    start = time.time()
    result = build_index()
    elapsed = time.time() - start
    print(f"\n{_bold('Reference Index Built')}")
    print(f"  Patterns indexed:  {result.get('patterns_indexed', '?')}")
    print(f"  Languages:         {', '.join(result.get('languages', []))}")
    print(f"  Time:              {elapsed:.1f}s")


def cmd_regression_report(args):
    agent = get_agent(args.agent_id)
    name = agent.name if agent else args.agent_id[:8]
    print(f"\n{_bold(f'Full Regression Report: {name}')}\n")

    # Trend
    result = detect_regression(args.agent_id, window_size=args.window, score_delta_threshold=args.delta)
    print(f"[Trend Analysis]")
    print(f"  Previous score:       {result.previous_score}")
    print(f"  Current score:        {_color_score(result.current_score)} ({result.current_score:.1f})")
    print(f"  Score delta:          {result.score_delta:+.1f}")
    print(f"  Direction:            {result.streak_direction}")
    print(f"  Streak length:        {result.streak_length}x")
    print(f"  Regression detected:  {result.regression_detected}\n")

    # Averages
    avgs = get_agent_avg_scores(args.agent_id, window_commits=args.window)
    print(f"[Average Scores (last {args.window} commits)]")
    print(f"  Overall:        {_color_score(avgs.get('avg_overall', 0) or 0)}")
    print(f"  Security:       {_color_score(avgs.get('avg_security', 0) or 0)}")
    print(f"  Style:          {_color_score(avgs.get('avg_style', 0) or 0)}")
    print(f"  Architecture:   {_color_score(avgs.get('avg_architecture', 0) or 0)}")
    print(f"  Reference:     {_color_score(avgs.get('avg_reference', 0) or 0)}")
    print(f"  Commit count:  {avgs.get('commit_count', 0)}\n")

    # History
    trend = get_agent_score_trend(args.agent_id, limit=args.window)
    if trend:
        print(f"[Recent Commits]")
        for entry in trend:
            print(f"  {_color_score(entry['score']):>6}  {entry.get('commit_hash', '—')[:8]}")
    print()


def cmd_leaderboard(args):
    board = get_agent_leaderboard(limit=args.limit, window_commits=args.window)
    if not board:
        print("No agent data yet.")
        return
    print(f"\n{_bold(f'Agent Leaderboard (last {args.window} commits)')}")
    print(f"{'Rank':<6} {'Name':<28} {'Avg Score':<12} {'Trend':<12} {'Δ':<8} {'Commits'}")
    print("-" * 80)
    for i, entry in enumerate(board, 1):
        score = _color_score(entry["avg_score"])
        trend_icon = {"improving": "↑", "regressing": "↓", "stable": "→"}.get(entry["trend"], "?")
        delta = f"{entry['score_delta']:+.1f}"
        print(f"{i:<6} {entry['name']:<28} {score:<12} {entry['trend']:<12} {delta:<8} {entry['commit_count']}")
    print()


def cmd_register_product(args):
    """Register RedFlag as a product in the Mithril UnifiedIdentity SSO registry."""
    secret = args.admin_secret or os.environ.get("MITHRIL_ADMIN_SECRET", "")
    if not secret:
        print("ERROR: --admin-secret or MITHRIL_ADMIN_SECRET required")
        sys.exit(1)

    product = {
        "name": "RedFlag Agent Observer",
        "slug": "redflag-observer",
        "description": "Autonomous coding agent monitoring — code review, regression tracking, threat alerting",
        "version": "0.1.0",
        "auth_method": "bearer",
        "endpoints": {
            "api": os.environ.get("REDFLAG_API_URL", "http://localhost:8021/observer"),
            "mcp_stdio": "python -m src.observer.mcp_server",
            "mcp_http": os.environ.get("REDFLAG_API_URL", "http://localhost:8021/observer/mcp"),
        },
        "capabilities": [
            "code_review",
            "regression_detection",
            "agent_heartbeat",
            "reference_db",
            "mcp_stdio",
            "mcp_http",
        ],
        "metadata": {
            "mithril_ethos": "sovereignty_first",
            "self_hostable": True,
            "open_source": True,
        },
    }

    # Try to import and use the product registry from MithrilUnifiedIdentity
    try:
        sys.path.insert(0, "/home/workspace/MithrilUnifiedIdentity/src")
        from auth.product_registry import register_product
        result = register_product(product, admin_secret=secret)
        print(f"\n{_bold('Product Registered in MithrilUnifiedIdentity')}")
        print(f"  Product ID: {result.get('id', '?')}")
        print(f"  Message:    {result.get('message', '')}")
    except ImportError:
        print(f"\n[INFO] MithrilUnifiedIdentity not accessible at expected path.")
        print(f"  Product definition ready — manually register at:")
        print(f"  POST /auth/admin/products with admin secret")
        print(f"\n  Product: {json.dumps(product, indent=2)}")
    except Exception as e:
        print(f"ERROR registering: {e}")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="RedFlag Admin CLI")
    sub = parser.add_subparsers(dest="cmd")

    # Agents
    agents = sub.add_parser("agents", help="Manage registered agents")
    agents_sub = agents.add_subparsers(dest="sub")

    p = agents_sub.add_parser("list", help="List all agents")
    p.add_argument("--status", help="Filter by status: active/dormant/suspended")
    p.set_defaults(func=cmd_agents_list)

    p = agents_sub.add_parser("register", help="Register a new agent")
    p.add_argument("--name", required=True, help="Agent name")
    p.add_argument("--owner", required=True, help="Owner email")
    p.add_argument("--language", required=True, help="Primary language")
    p.add_argument("--framework", help="Framework")
    p.add_argument("--capabilities", nargs="+", help="Capabilities")
    p.add_argument("--tags", nargs="+", help="Tags")
    p.add_argument("--threshold", type=float, default=60.0, help="Review threshold (default 60)")
    p.set_defaults(func=cmd_agents_register)

    p = agents_sub.add_parser("history", help="Show agent score history")
    p.add_argument("agent_id", help="Agent ID")
    p.add_argument("--limit", type=int, default=20)
    p.set_defaults(func=cmd_agents_history)

    p = agents_sub.add_parser("trend", help="Show regression/trend for an agent")
    p.add_argument("agent_id", help="Agent ID")
    p.add_argument("--window", type=int, default=5, help="Window size (default 5)")
    p.add_argument("--delta", type=float, default=10.0, help="Delta threshold (default 10)")
    p.set_defaults(func=cmd_agents_trend)

    # Alerts
    alerts = sub.add_parser("alerts", help="Manage alerts")
    alerts_sub = alerts.add_subparsers(dest="sub")
    p = alerts_sub.add_parser("list", help="List alerts")
    p.add_argument("--status", help="Filter: unresolved/all")
    p.add_argument("--limit", type=int, default=50)
    p.set_defaults(func=cmd_alerts_list)
    p = alerts_sub.add_parser("resolve", help="Resolve an alert")
    p.add_argument("alert_id", type=int, help="Alert ID")
    p.set_defaults(func=cmd_alerts_resolve)

    # Reference DB
    ref = sub.add_parser("reference", help="Reference database management")
    ref_sub = ref.add_subparsers(dest="sub")
    p = ref_sub.add_parser("stats", help="Show reference DB statistics")
    p.set_defaults(func=cmd_reference_stats)
    p = ref_sub.add_parser("rebuild", help="Rebuild reference index from seed data")
    p.set_defaults(func=cmd_reference_rebuild)

    # Regression
    p = sub.add_parser("regression", help="Regression report for an agent")
    p.add_argument("agent_id", help="Agent ID")
    p.add_argument("--window", type=int, default=5)
    p.add_argument("--delta", type=float, default=10.0)
    p.set_defaults(func=cmd_regression_report)

    # Leaderboard
    p = sub.add_parser("leaderboard", help="Agent leaderboard")
    p.add_argument("--limit", type=int, default=20)
    p.add_argument("--window", type=int, default=10)
    p.set_defaults(func=cmd_leaderboard)

    # Product registration
    p = sub.add_parser("register-product", help="Register RedFlag in MithrilUnifiedIdentity SSO")
    p.add_argument("--admin-secret", help="Mithril admin secret")
    p.set_defaults(func=cmd_register_product)

    args = parser.parse_args()
    if not args.cmd:
        parser.print_help()
        return
    args.func(args)


if __name__ == "__main__":
    main()
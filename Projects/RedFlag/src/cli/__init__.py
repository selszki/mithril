#!/usr/bin/env python3
"""
RedFlag CLI — Command-line interface for RedFlag threat monitoring.
Supports scan, monitor, alerts, agent, report, and config commands.

Usage:
    redflag scan breach me@example.com
    redflag scan domain example.com
    redflag scan dns example.com --full
    redflag monitor add me@example.com --domain example.com
    redflag monitor list
    redflag monitor remove me@example.com
    redflag alerts list [--unresolved] [--severity HIGH]
    redflag alerts resolve <alert_id>
    redflag agents list
    redflag agents history <agent_id> [--limit 20]
    redflag report html --output report.html
    redflag report pdf --output report.pdf
    redflag config set HIBP_API_KEY=xxxx
    redflag config list
    redflag config validate
    redflag version
"""
import sys
import os

# Ensure src/ is on path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "src"))

import argparse
import json
import textwrap
from datetime import datetime, timezone
from typing import Optional

from monitor.scheduler import init_db, add_entry, remove_entry, get_status, run_full_scan
from monitor.alerter import (
    get_unresolved_alerts,
    mark_resolved,
    get_alert_summary,
    AlertType,
    AlertSeverity,
)
from agent_registry import list_agents, get_agent, get_agent_score_trend, AgentStatus
from logging_config import get_logger

log = get_logger("cli.main")


def _color(s: str, code: str) -> str:
    return f"\033[{code}m{s}\033[0m"


def _bold(s: str) -> str:
    return _color(s, "1")


def _dim(s: str) -> str:
    return _color(s, "2")


def _red(s: str) -> str:
    return _color(s, "91")


def _green(s: str) -> str:
    return _color(s, "92")


def _yellow(s: str) -> str:
    return _color(s, "93")


def _cyan(s: str) -> str:
    return _color(s, "96")


def _breach_table(results: list) -> None:
    if not results:
        print("  No breaches found.")
        return
    print(f"\n  {'Source':<15} {'Breach':<30} {'Date':<12} {'Types'}")
    print(f"  {'-'*75}")
    for b in results[:20]:
        source = b.get("source", "?").upper()
        name = (b.get("name") or b.get("title") or "?")[:28]
        date = (b.get("date") or b.get("breach_date") or "?")[:10]
        types = ", ".join(b.get("data_types", b.get("description", "").split(",")))[:30]
        print(f"  {source:<15} {name:<30} {date:<12} {types}")
    if len(results) > 20:
        print(f"\n  ... and {len(results) - 20} more breach(es).")


def _threat_score_color(score: int) -> str:
    if score >= 80:
        return _red(f"{score}")
    elif score >= 60:
        return _yellow(f"{score}")
    elif score >= 40:
        return _color(f"{score}", "33")
    else:
        return _green(f"{score}")


def cmd_scan_breach(args) -> None:
    from scanners.breach_aggregator import full_breach_scan
    from models import ExposureLevel
    print(f"\n{_bold('[Breach Scan]')} {args.email}")
    result = full_breach_scan(args.email)
    score = result.get("exposure_score", 0)
    level = result.get("exposure_level", "LOW")
    sources = result.get("sources_with_breaches", 0)
    total = result.get("total_breaches", 0)
    print(f"  Exposure Score: {_threat_score_color(score)} ({level})")
    print(f"  Breaches: {total} across {sources} source(s)")
    if result.get("data_types_exposed"):
        types = ", ".join(result["data_types_exposed"])
        print(f"  Data exposed: {types}")
    _breach_table(result.get("all_breaches", []))


def cmd_scan_domain(args) -> None:
    from scanners.dns_scanner import scan as dns_scan
    print(f"\n{_bold('[DNS Scan]')} {args.domain}")
    result = dns_scan(args.domain)
    score = result.get("threat_score", 0)
    level = result.get("threat_level", "LOW")
    print(f"  Threat Score: {_threat_score_color(score)} ({level})")
    risks = result.get("risks", [])
    if risks:
        print(f"  Risks: {', '.join(risks)}")
    whois = result.get("whois", {})
    if whois:
        reg = whois.get("registrar", "?")
        print(f"  Registrar: {reg}")
        ns = whois.get("nameservers", [])
        if ns:
            print(f"  Name Servers: {', '.join(ns[:4])}")


def cmd_scan_dns(args) -> None:
    from scanners.dns_scanner import scan as dns_scan, tls_check, email_security
    domain = args.domain
    print(f"\n{_bold('[DNS Threat Scan]')} {domain}")
    result = dns_scan(domain)
    score = result.get("threat_score", 0)
    level = result.get("threat_level", "LOW")
    print(f"  Threat Score: {_threat_score_color(score)} ({level})")
    if args.full:
        tls = tls_check(domain)
        email = email_security(domain)
        print(f"  TLS: {tls.get('grade', '?')} (expires {tls.get('days_until_expiry', '?')} days)")
        print(f"  SPF: {email.get('spf', '?')}")
        print(f"  DMARC: {email.get('dmarc', '?')}")


def cmd_monitor_add(args) -> None:
    entry = add_entry(args.email, args.domain or "", args.interval or 24)
    if entry["status"] == "exists":
        print(f"  Already monitoring {args.email}")
    else:
        print(f"  Added {args.email} to monitoring (interval: {entry.get('scan_interval_hours', 24)}h)")


def cmd_monitor_list(args) -> None:
    status = get_status()
    entries = status.get("entries", [])
    if not entries:
        print("No entries being monitored.")
        return
    print(f"\n{_bold('[Monitored Entries]')}")
    print(f"  {'Email':<35} {'Domain':<25} {'Score':<8} {'Level':<10} {'Last Scan'}")
    print(f"  {'-'*90}")
    for e in entries:
        email = e.get("email", "")[:33]
        domain = e.get("domain", "")[:23]
        score = _threat_score_color(e.get("threat_score", 0))
        level = e.get("exposure_level", "?")[:8]
        last = e.get("last_scan", "never")[:19]
        print(f"  {email:<35} {domain:<25} {score:<8} {level:<10} {last}")


def cmd_monitor_remove(args) -> None:
    result = remove_entry(args.email)
    print(f"  {result.get('message', 'Removed')}")


def cmd_monitor_status(args) -> None:
    status = get_status(args.email if args.email else None)
    print(json.dumps(status, indent=2, default=str))


def cmd_alerts_list(args) -> None:
    severity_filter = args.severity.upper() if args.severity else None
    all_alerts = get_unresolved_alerts()
    if severity_filter:
        all_alerts = [a for a in all_alerts if a.get("severity") == severity_filter]
    if not all_alerts:
        print("No alerts.")
        return
    print(f"\n{_bold('[Alerts]')}")
    print(f"  {'ID':<6} {'Sev':<8} {'Type':<38} {'Msg':<40} {'When'}")
    print(f"  {'-'*110}")
    for a in all_alerts[: args.limit]:
        sid = a.get("severity", "?")[:6]
        sev_color = {"CRITICAL": _red, "HIGH": _red, "MEDIUM": _yellow, "LOW": _green}.get(sid, lambda s: s)
        atype = a.get("alert_type", "?")[:36]
        msg = a.get("message", "")[:38]
        when = a.get("created_at", "")[:19]
        print(f"  {a.get('id', '?'):<6} {sev_color(sid):<8} {atype:<38} {msg:<40} {when}")


def cmd_alerts_resolve(args) -> None:
    result = mark_resolved(args.alert_id)
    print(f"  Alert {args.alert_id}: {result.get('status', '?')}")


def cmd_agents_list(args) -> None:
    agents = list_agents(AgentStatus(args.status) if args.status else None)
    if not agents:
        print("No agents registered.")
        return
    print(f"\n{_bold('[Registered Agents]')}")
    print(f"  {'Name':<28} {'Language':<12} {'Status':<10} {'Last Heartbeat':<20}")
    print(f"  {'-'*80}")
    for a in agents:
        hb = (a.last_heartbeat or "never")
        if isinstance(hb, str):
            hb = hb[:19]
        elif hasattr(hb, "isoformat"):
            hb = hb.isoformat()[:19]
        print(f"  {a.name:<28} {a.language:<12} {a.status.value:<10} {hb:<20}")


def cmd_agents_history(args) -> None:
    trend = get_agent_score_trend(args.agent_id, limit=args.limit)
    if not trend:
        print(f"No history for {args.agent_id[:8]}.")
        return
    print(f"\n{_bold('[Score History]')}")
    print(f"  {'When':<22} {'Commit':<10} {'File':<24} {'Score':<8}")
    print(f"  {'-'*70}")
    for entry in trend:
        commit = (entry.get("commit_hash") or "?")[:8]
        fp = (entry.get("file_path") or "?")[:22]
        score = _threat_score_color(entry["score"])
        when = entry["created_at"][:19]
        print(f"  {when:<22} {commit:<10} {fp:<24} {score:<8}")


def cmd_report_html(args) -> None:
    from reports.html_report import generate_html_report
    print("Generating HTML threat report...")
    path = generate_html_report(args.output or "redflag-report.html")
    print(f"  Report saved to: {path}")


def cmd_report_pdf(args) -> None:
    from reports.pdf_report import generate_pdf_report
    print("Generating PDF threat report...")
    path = generate_pdf_report(args.output or "redflag-report.pdf")
    print(f"  Report saved to: {path}")


def cmd_config_list(args) -> None:
    # Show which environment variables are set
    keys = ["HIBP_API_KEY", "LEAKCHECK_API_KEY", "DEHASHED_API_KEY", "REDFLAG_DB", "REDFLAG_API_URL"]
    print(f"\n{_bold('[RedFlag Configuration]')}")
    for k in keys:
        val = os.environ.get(k, "")
        if val:
            # Mask secret values
            display = val[:4] + "*" * (len(val) - 4) if len(val) > 6 else "****"
            print(f"  {k}: {display}")
        else:
            print(f"  {k}: {_dim('(not set)')}")


def cmd_config_set(args) -> None:
    key, _, val = args.varval.partition("=")
    if not val:
        print(f"  Error: expected KEY=VALUE, got '{args.varval}'")
        sys.exit(1)
    os.environ[key.upper()] = val
    print(f"  Set {key.upper()} (exported to current process)")


def cmd_config_validate(args) -> None:
    errors = []
    if not os.environ.get("HIBP_API_KEY"):
        errors.append("HIBP_API_KEY not set — breach checks will be limited")
    if not os.environ.get("REDFLAG_DB"):
        errors.append("REDFLAG_DB not set — using default /tmp/redflag_monitor.db")
    if not errors:
        print("  Configuration valid.")
    else:
        print("  Configuration issues:")
        for e in errors:
            print(f"    - {e}")


def cmd_version(args) -> None:
    print("RedFlag CLI v0.1.0")


def main() -> None:
    init_db()
    parser = argparse.ArgumentParser(
        prog="redflag",
        description="RedFlag CLI — Real-time threat exposure monitoring",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=textwrap.dedent("""\
            Examples:
              redflag scan breach me@example.com
              redflag scan domain example.com
              redflag monitor add me@example.com --domain example.com
              redflag alerts list --severity HIGH
              redflag report html --output report.html
              redflag config set HIBP_API_KEY=xxxx
        """),
    )
    sub = parser.add_subparsers(dest="cmd", metavar="COMMAND")

    # scan
    scan = sub.add_parser("scan", help="Run a threat scan")
    scan_sub = scan.add_subparsers(dest="sub", metavar="SCAN_TYPE")

    p = scan_sub.add_parser("breach", help="Breach scan for an email")
    p.add_argument("email", help="Email address to check")
    p.set_defaults(func=cmd_scan_breach)

    p = scan_sub.add_parser("domain", help="DNS threat scan for a domain")
    p.add_argument("domain", help="Domain to scan")
    p.set_defaults(func=cmd_scan_domain)

    p = scan_sub.add_parser("dns", help="Full DNS scan (DNS + TLS + email security)")
    p.add_argument("domain", help="Domain to scan")
    p.add_argument("--full", action="store_true", help="Include TLS and email security checks")
    p.set_defaults(func=cmd_scan_dns)

    # monitor
    mon = sub.add_parser("monitor", help="Manage monitored entries")
    mon_sub = mon.add_subparsers(dest="sub", metavar="ACTION")

    p = mon_sub.add_parser("add", help="Add email/domain to monitoring")
    p.add_argument("email", help="Email address")
    p.add_argument("--domain", default="", help="Associated domain")
    p.add_argument("--interval", type=int, default=24, help="Scan interval in hours (default 24)")
    p.set_defaults(func=cmd_monitor_add)

    p = mon_sub.add_parser("list", help="List all monitored entries")
    p.set_defaults(func=cmd_monitor_list)

    p = mon_sub.add_parser("remove", help="Remove an entry from monitoring")
    p.add_argument("email", help="Email address")
    p.set_defaults(func=cmd_monitor_remove)

    p = mon_sub.add_parser("status", help="Get monitoring status")
    p.add_argument("--email", default="", help="Specific email (optional)")
    p.set_defaults(func=cmd_monitor_status)

    # alerts
    alerts = sub.add_parser("alerts", help="Manage alerts")
    alerts_sub = alerts.add_subparsers(dest="sub", metavar="ACTION")

    p = alerts_sub.add_parser("list", help="List active alerts")
    p.add_argument("--unresolved", action="store_true", help="Show only unresolved")
    p.add_argument("--severity", default="", help="Filter by severity")
    p.add_argument("--limit", type=int, default=50, help="Max results")
    p.set_defaults(func=cmd_alerts_list)

    p = alerts_sub.add_parser("resolve", help="Resolve an alert")
    p.add_argument("alert_id", type=int, help="Alert ID")
    p.set_defaults(func=cmd_alerts_resolve)

    # agents
    agents = sub.add_parser("agents", help="Manage registered agents")
    agents_sub = agents.add_subparsers(dest="sub", metavar="ACTION")

    p = agents_sub.add_parser("list", help="List all registered agents")
    p.add_argument("--status", default="", help="Filter by status")
    p.set_defaults(func=cmd_agents_list)

    p = agents_sub.add_parser("history", help="Show agent score history")
    p.add_argument("agent_id", help="Agent ID")
    p.add_argument("--limit", type=int, default=20)
    p.set_defaults(func=cmd_agents_history)

    # report
    report = sub.add_parser("report", help="Generate threat exposure reports")
    report_sub = report.add_subparsers(dest="sub", metavar="FORMAT")

    p = report_sub.add_parser("html", help="Generate HTML report")
    p.add_argument("--output", default="redflag-report.html", help="Output file")
    p.set_defaults(func=cmd_report_html)

    p = report_sub.add_parser("pdf", help="Generate PDF report")
    p.add_argument("--output", default="redflag-report.pdf", help="Output file")
    p.set_defaults(func=cmd_report_pdf)

    # config
    cfg = sub.add_parser("config", help="Manage RedFlag configuration")
    cfg_sub = cfg.add_subparsers(dest="sub", metavar="ACTION")

    p = cfg_sub.add_parser("list", help="List current configuration")
    p.set_defaults(func=cmd_config_list)

    p = cfg_sub.add_parser("set", help="Set an environment variable (process-scoped)")
    p.add_argument("varval", help="KEY=VALUE")
    p.set_defaults(func=cmd_config_set)

    p = cfg_sub.add_parser("validate", help="Validate configuration")
    p.set_defaults(func=cmd_config_validate)

    # version
    p = sub.add_parser("version", help="Show version")
    p.set_defaults(func=cmd_version)

    args = parser.parse_args()
    if not args.cmd:
        parser.print_help()
        return
    if hasattr(args, "func"):
        try:
            args.func(args)
        except Exception as e:
            log.error(f"Command failed: {e}")
            print(f"\n  Error: {e}")
            sys.exit(1)
    else:
        parser.print_help()


if __name__ == "__main__":
    main()

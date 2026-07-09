#!/usr/bin/env python3
"""Warden Network Scanner — active and passive scanning utilities."""
import ipaddress, socket, secrets, time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Optional
from concurrent.futures import ThreadPoolExecutor, as_completed


@dataclass
class PortResult:
    port: int
    protocol: str
    state: str      # open | closed | filtered
    service: str


@dataclass
class HostResult:
    ip: str
    hostname: Optional[str]
    ports: list[PortResult]
    os_guess: Optional[str] = None
    is_live: bool = False


COMMON_PORTS = [
    (21, "ftp"), (22, "ssh"), (23, "telnet"), (25, "smtp"), (53, "dns"),
    (80, "http"), (110, "pop3"), (143, "imap"), (443, "https"), (445, "smb"),
    (993, "imaps"), (995, "pop3s"), (3306, "mysql"), (3389, "rdp"),
    (5432, "postgres"), (5900, "vnc"), (6379, "redis"), (8080, "http-alt"),
    (8443, "https-alt"), (9200, "elasticsearch"), (27017, "mongodb"),
]


def _resolve_service(port: int) -> str:
    for p, name in COMMON_PORTS:
        if p == port:
            return name
    return "unknown"


def _is_port_open(host: str, port: int, timeout: float = 1.0) -> PortResult:
    """TCP connect scan of a single port."""
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))
        sock.close()
        state = "open" if result == 0 else "closed"
        return PortResult(port=port, protocol="tcp", state=state, service=_resolve_service(port))
    except socket.error:
        return PortResult(port=port, protocol="tcp", state="filtered", service=_resolve_service(port))


def _ping_host(host: str, timeout: float = 2.0) -> bool:
    """Check if host responds to TCP SYN on common ports."""
    for port, _ in COMMON_PORTS[:5]:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(timeout)
            if sock.connect_ex((host, port)) == 0:
                sock.close()
                return True
            sock.close()
        except socket.error:
            continue
    return False


def scan_host(host: str, ports: Optional[list[int]] = None,
             concurrency: int = 20) -> HostResult:
    """
    Scan a single host — TCP connect scan on specified ports.
    Returns open ports and basic host info.
    """
    target_ports = ports or [p for p, _ in COMMON_PORTS]
    is_live = _ping_host(host)
    hostname = None
    try:
        hostname = socket.gethostbyaddr(host)[0]
    except socket.herror:
        pass

    open_ports = []
    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = {executor.submit(_is_port_open, host, p): p for p in target_ports}
        for future in as_completed(futures):
            result = future.result()
            if result.state == "open":
                open_ports.append(result)

    return HostResult(
        ip=host,
        hostname=hostname,
        ports=sorted(open_ports, key=lambda x: x.port),
        is_live=is_live,
    )


def scan_network(cidr: str, ports: Optional[list[int]] = None,
                concurrency: int = 50, max_hosts: int = 256) -> list[HostResult]:
    """
    Scan an entire subnet. Returns live hosts and their open ports.
    Use responsibly — this is a legitimate network diagnostic tool.
    """
    try:
        network = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        raise ValueError(f"Invalid CIDR: {cidr}")

    hosts = list(network.hosts())[:max_hosts]
    results = []

    with ThreadPoolExecutor(max_workers=concurrency) as executor:
        futures = {executor.submit(scan_host, str(h), ports): h for h in hosts}
        for future in as_completed(futures):
            try:
                result = future.result()
                if result.is_live or result.ports:
                    results.append(result)
            except Exception:
                continue

    return results


def generate_report(results: list[HostResult]) -> str:
    """Generate a text scan report."""
    lines = [f"Warden Network Scan Report — {datetime.now(timezone.utc).isoformat()}",
             f"Hosts scanned: {len(results)}",
             ""]
    for host in results:
        lines.append(f"Host: {host.ip} {'(' + host.hostname + ')' if host.hostname else ''}")
        lines.append(f"  Live: {host.is_live}")
        if host.ports:
            lines.append(f"  Open ports:")
            for p in host.ports:
                lines.append(f"    {p.port}/tcp {p.service} ({p.state})")
        else:
            lines.append("  No open ports")
        lines.append("")
    return "\n".join(lines)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Warden Network Scanner")
    parser.add_argument("target", help="Host or CIDR (e.g. 192.168.1.1 or 192.168.1.0/24)")
    parser.add_argument("--ports", type=lambda x: [int(p) for p in x.split(",")], default=None,
                       help="Comma-separated ports (default: common ports)")
    parser.add_argument("-j", "--json", action="store_true", help="JSON output")
    args = parser.parse_args()

    if "/" in args.target:
        results = scan_network(args.target, ports=args.ports)
        report = generate_report(results)
    else:
        result = scan_host(args.target, ports=args.ports)
        results = [result]
        report = generate_report(results)

    if args.json:
        import json
        print(json.dumps([{"ip": r.ip, "hostname": r.hostname, "is_live": r.is_live,
                           "ports": [{"port": p.port, "service": p.service, "state": p.state}
                                     for p in r.ports]}
                         for r in results], indent=2))
    else:
        print(report)

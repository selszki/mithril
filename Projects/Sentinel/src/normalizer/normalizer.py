#!/usr/bin/env python3
"""
Sentinel Normalizer — OCSF Event Normalization
Converts raw log lines from any supported source into OCSF-compliant events.
Each source type has its own parser; the normalizer routes to the right one.
"""
import re, json, socket
from datetime import datetime, timezone
from typing import Optional
from uuid import uuid4

from shared.models import (
    OCSFEvent, OCSFClassUID, OCSFType, Severity,
    LogSourceType, Actor, Object, NetworkEndpoint,
)


def _uid() -> str:
    return str(uuid4())[:16]


def _severity_id(sev: str) -> int:
    """Map string severity to OCSF severity_id (0-5)."""
    return {
        "unknown": 0, "low": 1, "medium": 2, "high": 3, "critical": 4, "fatal": 5,
    }.get(sev.lower(), 0)


def _timestamp(ts: Optional[str]) -> datetime:
    """Parse various timestamp formats to UTC datetime."""
    if not ts:
        return datetime.now(timezone.utc)
    for fmt in (
        "%Y-%m-%dT%H:%M:%S.%fZ",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S",
        "%b %d %H:%M:%S",
        "%Y/%m/%d %H:%M:%S",
    ):
        try:
            dt = datetime.strptime(ts.strip(), fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


# ── auditd ────────────────────────────────────────────────────────────────────────

def parse_auditd(line: str, source_name: str = "auditd") -> OCSFEvent:
    """
    Parse Linux auditd (audit.log) lines.
    Format: type=SYSCALL msg=audit(1609459200.123:456): arch=c000003e syscall=59 ...
    """
    try:
        raw = line.strip()
        # Extract timestamp from msg=audit(TIME:ID)
        m = re.search(r"msg=audit\((\d+)\.(\d+)", raw)
        if m:
            ts_sec, ts_usec = int(m.group(1)), int(m.group(2))
            event_time = datetime.fromtimestamp(ts_sec + ts_usec / 1e6, tz=timezone.utc)
        else:
            event_time = datetime.now(timezone.utc)

        # Extract type
        type_m = re.search(r"type=(\S+)", raw)
        event_type = type_m.group(1) if type_m else "UNKNOWN"

        # Extract key fields
        exe_m = re.search(r"exe=\"?([^\"]+)\"?", raw)
        user_m = re.search(r"auid=(\d+)", raw)
        pid_m = re.search(r"pid=(\d+)", raw)
        syscall_m = re.search(r"syscall=(\d+)", raw)

        # Map auditd type to severity
        severity_map = {
            "SYSCALL": "medium", "EXECVE": "low", "CONNECT": "low",
            "ACCEPT": "low", "BPRM_EXECVE": "low", "SERVICE_START": "low",
            "USER_AUTH": "high", "USER_LOGIN": "high", "USER_CMD": "medium",
            "ANOM_LINK": "critical", "ANOM_EXEC": "critical", "ANOM_CRYPTO_FAIL": "critical",
            "SELINUX_ERR": "high",
        }
        severity = severity_map.get(event_type, "low")

        # Map syscall to OCSF class
        class_map = {
            "59": OCSFClassUID.FILE_ACTIVITY,   # exec
            "2": OCSFClassUID.FILE_CREATION,    # creat
            "87": OCSFClassUID.FILE_DELETION,    # unlink
            "2": OCSFClassUID.FILE_MODIFICATION,# open write
            "42": OCSFClassUID.NETWORK_CONNECTION,  # connect
            "3": OCSFClassUID.NETWORK_CONNECTION,   # close
        }
        class_uid = class_map.get(syscall_m.group(1) if syscall_m else "", OCSFClassUID.PROCESS_ACTIVITY)

        actor = Actor(
            id=user_m.group(1) if user_m else None,
            type="user" if user_m else "process",
        )

        obj = Object(name=exe_m.group(1) if exe_m else None) if exe_m else None

        return OCSFEvent(
            uid=_uid(), record_index=0, time=event_time,
            category_uid=OCSFType.SECURITY.value, class_uid=class_uid.value,
            severity_id=_severity_id(severity), source=source_name, source_name=socket.gethostname(),
            source_type=LogSourceType.AUDITD.value, source_module="normalizer",
            event_type=event_type, severity=severity,
            actor=actor, object=obj, raw_data=raw,
        )
    except Exception:
        return OCSFEvent(
            uid=_uid(), record_index=0, time=datetime.now(timezone.utc),
            category_uid=0, class_uid=0, severity_id=0,
            source=source_name, source_name=socket.gethostname(),
            source_type=LogSourceType.AUDITD.value, source_module="normalizer",
            event_type="PARSE_ERROR", severity="unknown", raw_data=line,
        )


# ── Nginx / Apache / Caddy ────────────────────────────────────────────────────

def parse_nginx_access(line: str, source_name: str = "nginx") -> OCSFEvent:
    """Parse Nginx access log to OCSF HTTP_REQUEST event."""
    # Standard Nginx combined format
    # 192.168.1.1 - - [10/Oct/2020:13:55:36 +0000] "GET /api HTTP/1.1" 200 1234 "http://ref.com" "Mozilla/5.0"
    pattern = re.compile(
        r'(?P<ip>[^\s]+) - [^\s]+ \[(?P<timestamp>[^\]]+)\] '
        r'"(?P<method>\S+) (?P<path>\S+) (?P<protocol>[^"]+)" '
        r'(?P<status>\d+) (?P<size>\d+)'
    )
    m = pattern.match(line.strip())
    if not m:
        return OCSFEvent(
            uid=_uid(), record_index=0, time=datetime.now(timezone.utc),
            category_uid=OCSFType.NETWORK.value, class_uid=OCSFClassUID.HTTP_REQUEST.value,
            severity_id=0, source=source_name, source_name=source_name,
            source_type=LogSourceType.NGINX.value, source_module="normalizer",
            event_type="parse_error", severity="unknown", raw_data=line,
        )

    ip = m.group("ip")
    ts_str = m.group("timestamp")
    method = m.group("method")
    path = m.group("path")
    status = int(m.group("status"))

    # Parse timestamp
    try:
        event_time = datetime.strptime(ts_str, "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        event_time = datetime.now(timezone.utc)

    # Status-based severity
    if status >= 500:
        severity = "high"
    elif status >= 400:
        severity = "medium"
    else:
        severity = "low"

    src = NetworkEndpoint(ip=ip, protocol="HTTP")
    return OCSFEvent(
        uid=_uid(), record_index=0, time=event_time,
        category_uid=OCSFType.NETWORK.value, class_uid=OCSFClassUID.HTTP_REQUEST.value,
        severity_id=_severity_id(severity), source=source_name, source_name=source_name,
        source_type=LogSourceType.NGINX.value, source_module="normalizer",
        event_type=f"{method} {path}", status="success" if status < 400 else "failure",
        status_code=str(status), severity=severity,
        src_endpoint=src, raw_data=line,
    )


def parse_apache_access(line: str, source_name: str = "apache") -> OCSFEvent:
    """Parse Apache common/log format — same structure as Nginx."""
    return parse_nginx_access(line, source_name)


def parse_caddy_access(line: str, source_name: str = "caddy") -> OCSFEvent:
    """Parse Caddy JSON access log."""
    try:
        data = json.loads(line)
        fields = data if isinstance(data, dict) else {}
    except json.JSONDecodeError:
        return parse_nginx_access(line, source_name)

    ts = fields.get("ts", datetime.now().timestamp())
    event_time = datetime.fromtimestamp(ts, tz=timezone.utc)
    status = int(fields.get("status", 0))
    severity = "high" if status >= 500 else "medium" if status >= 400 else "low"
    remote = fields.get("remote", "")
    method = fields.get("method", "")
    path = fields.get("path", "")

    src = NetworkEndpoint(ip=remote, protocol="HTTP")
    return OCSFEvent(
        uid=_uid(), record_index=0, time=event_time,
        category_uid=OCSFType.NETWORK.value, class_uid=OCSFClassUID.HTTP_REQUEST.value,
        severity_id=_severity_id(severity), source=source_name, source_name=source_name,
        source_type=LogSourceType.CADDY.value, source_module="normalizer",
        event_type=f"{method} {path}", status="success" if status < 400 else "failure",
        status_code=str(status), severity=severity,
        src_endpoint=src, raw_data=line,
    )


# ── Cloudflare ────────────────────────────────────────────────────────────────

def parse_cloudflare(line: str, source_name: str = "cloudflare") -> OCSFEvent:
    """Parse Cloudflare Logpush JSON."""
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return OCSFEvent(
            uid=_uid(), record_index=0, time=datetime.now(timezone.utc),
            category_uid=0, class_uid=0, severity_id=0,
            source=source_name, source_name=source_name,
            source_type=LogSourceType.CLOUDFLARE.value, source_module="normalizer",
            event_type="parse_error", severity="unknown", raw_data=line,
        )

    ts = data.get("EdgeStartTimestamp", datetime.now().timestamp())
    # Handle nanosecond precision timestamps (nanoseconds since epoch)
    if ts > 1e15:
        ts = ts / 1e9  # nanoseconds → seconds
    elif ts > 1e12:
        ts = ts / 1e6  # microseconds → seconds
    elif ts > 1e9:
        ts = ts / 1e3  # milliseconds → seconds
    event_time = datetime.fromtimestamp(ts, tz=timezone.utc)
    ray = data.get("CF-Ray", "")
    client_ip = data.get("ClientIP", "")
    uri = data.get("URI", data.get("RequestURI", ""))
    method = data.get("RequestMethod", "")
    status = int(data.get("EdgeResponseStatus", 0))

    severity = "high" if status >= 500 else "medium" if status >= 400 else "low"
    src = NetworkEndpoint(ip=client_ip)

    return OCSFEvent(
        uid=ray[:16] if ray else _uid(), record_index=0, time=event_time,
        category_uid=OCSFType.NETWORK.value, class_uid=OCSFClassUID.HTTP_REQUEST.value,
        severity_id=_severity_id(severity), source=source_name, source_name=source_name,
        source_type=LogSourceType.CLOUDFLARE.value, source_module="normalizer",
        event_type=f"{method} {uri}", status="success" if status < 400 else "failure",
        status_code=str(status), severity=severity,
        src_endpoint=src, raw_data=line,
    )


# ── GitHub Audit Log ─────────────────────────────────────────────────────────

def parse_github_audit(line: str, source_name: str = "github") -> OCSFEvent:
    """Parse GitHub Actions/Audit JSON log."""
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return OCSFEvent(
            uid=_uid(), record_index=0, time=datetime.now(timezone.utc),
            category_uid=0, class_uid=0, severity_id=0,
            source=source_name, source_name=source_name,
            source_type=LogSourceType.GITHUB_AUDIT.value, source_module="normalizer",
            event_type="parse_error", severity="unknown", raw_data=line,
        )

    ts = data.get("created_at", "")
    event_time = _timestamp(ts)
    action = data.get("action", "unknown")
    actor = data.get("actor", "")
    actor_ip = data.get("actor_ip", "")
    repo = data.get("repo", "")
    event = data.get("event", "")

    # GitHub action severity mapping
    severity_map = {
        "security": "critical", "vulnerability_alert": "high",
        "repo.destroy": "critical", "repo.create": "low",
        "org.disable_2fa": "critical", "org.enable_2fa": "low",
        "access_token.created": "medium", "oauth_access.created": "medium",
    }
    severity = "medium"
    for k, sev in severity_map.items():
        if k in action:
            severity = sev
            break

    actor_obj = Actor(name=actor, ip=actor_ip)
    obj = Object(name=repo, type="repository")

    # Map to OCSF class
    if "auth" in action or "login" in action:
        class_uid = OCSFClassUID.AUTHENTICATION.value
    elif "repo" in action:
        class_uid = OCSFClassUID.FILE_ACTIVITY.value
    else:
        class_uid = OCSFClassUID.SECURITY_ALERT.value

    return OCSFEvent(
        uid=_uid(), record_index=0, time=event_time,
        category_uid=OCSFType.SECURITY.value, class_uid=class_uid,
        severity_id=_severity_id(severity), source=source_name, source_name=source_name,
        source_type=LogSourceType.GITHUB_AUDIT.value, source_module="normalizer",
        event_type=action, severity=severity,
        actor=actor_obj, object=obj, raw_data=line,
    )


# ── Sysmon ─────────────────────────────────────────────────────────────────

def parse_sysmon(line: str, source_name: str = "sysmon") -> OCSFEvent:
    """Parse Windows Sysmon XML-style or JSON output."""
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return OCSFEvent(
            uid=_uid(), record_index=0, time=datetime.now(timezone.utc),
            category_uid=0, class_uid=0, severity_id=0,
            source=source_name, source_name=source_name,
            source_type=LogSourceType.SYSMON.value, source_module="normalizer",
            event_type="parse_error", severity="unknown", raw_data=line,
        )

    event_id = int(data.get("EventID", 0))
    ts = data.get("TimeCreated", {}).get("#text", "")
    event_time = _timestamp(ts)
    computer = data.get("Computer", "")
    actor_name = data.get("User", "")
    exe = data.get("Image", "")
    target = data.get("TargetFilename", "")

    # Sysmon EventID mapping
    event_map = {
        1: ("Process Creation", OCSFClassUID.PROCESS_CREATION),
        3: ("Network Connection", OCSFClassUID.NETWORK_CONNECTION),
        11: ("File Created", OCSFClassUID.FILE_CREATION),
        17: ("Pipe Created", OCSFClassUID.FILE_ACTIVITY),
        22: ("DNS Query", OCSFClassUID.DNS_REQUEST),
    }
    event_desc, class_uid = event_map.get(event_id, ("Unknown", OCSFClassUID.SECURITY_ALERT))
    severity = "medium"

    if event_id in (1, 22):
        severity = "low"
    elif event_id == 3:
        severity = "medium"

    obj = Object(name=target, type="file" if target else None)
    actor = Actor(name=actor_name, type="user")

    return OCSFEvent(
        uid=_uid(), record_index=0, time=event_time,
        category_uid=OCSFType.PROCESS.value, class_uid=class_uid.value,
        severity_id=_severity_id(severity), source=source_name, source_name=computer,
        source_type=LogSourceType.SYSMON.value, source_module="normalizer",
        event_type=event_desc, severity=severity,
        actor=actor, object=obj, raw_data=line,
    )


# ── AWS CloudTrail ───────────────────────────────────────────────────────────

def parse_cloudtrail(line: str, source_name: str = "cloudtrail") -> OCSFEvent:
    """Parse AWS CloudTrail JSON."""
    try:
        data = json.loads(line)
    except json.JSONDecodeError:
        return OCSFEvent(
            uid=_uid(), record_index=0, time=datetime.now(timezone.utc),
            category_uid=0, class_uid=0, severity_id=0,
            source=source_name, source_name=source_name,
            source_type=LogSourceType.AWS_CLOUDTRAIL.value, source_module="normalizer",
            event_type="parse_error", severity="unknown", raw_data=line,
        )

    ts = data.get("eventTime", "")
    event_time = _timestamp(ts)
    event_name = data.get("eventName", "")
    aws_region = data.get("awsRegion", "")
    source_ip = data.get("sourceIPAddress", "")
    user_identity = data.get("userIdentity", {})
    arn = user_identity.get("arn", "")

    # CloudTrail high-risk events
    high_risk_events = {
        "ConsoleLogin": "high", "AssumeRole": "medium",
        "CreateUser": "medium", "DeleteUser": "critical",
        "PutBucketPolicy": "high", "DeleteBucketPolicy": "high",
        "RunInstance": "low", "StopInstances": "medium",
        "DeleteSecurityGroup": "medium", "AuthorizeSecurityGroupIngress": "high",
    }
    severity = high_risk_events.get(event_name, "low")

    actor = Actor(
        name=user_identity.get("userName", ""),
        type=user_identity.get("type", ""),
        ip=source_ip,
        email=arn,
    )

    return OCSFEvent(
        uid=_uid(), record_index=0, time=event_time,
        category_uid=OCSFType.CLOUD.value, class_uid=OCSFClassUID.AUTHENTICATION.value,
        severity_id=_severity_id(severity), source=source_name, source_name=aws_region,
        source_type=LogSourceType.AWS_CLOUDTRAIL.value, source_module="normalizer",
        event_type=event_name, severity=severity,
        actor=actor, src_endpoint=NetworkEndpoint(ip=source_ip),
        raw_data=line,
    )


# ── Generic Syslog ───────────────────────────────────────────────────────────

def parse_syslog(line: str, source_name: str = "syslog") -> OCSFEvent:
    """Parse standard syslog lines."""
    # BSD syslog: <priority>timestamp host process[pid]: message
    pattern = re.compile(
        r'(?:<(?P<pri>\d+)>)?(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+(?P<host>\S+)\s+(?P<prog>[^[:\s]+)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)'
    )
    m = pattern.match(line.strip())
    if not m:
        return OCSFEvent(
            uid=_uid(), record_index=0, time=datetime.now(timezone.utc),
            category_uid=0, class_uid=0, severity_id=0,
            source=source_name, source_name=source_name,
            source_type=LogSourceType.SYSLOG.value, source_module="normalizer",
            event_type="raw", severity="unknown", raw_data=line,
        )

    pri = int(m.group("pri") or 0)
    facility = pri // 8
    severity_ocsf = pri % 8
    severity_map = {3: "critical", 4: "high", 5: "medium", 6: "low", 7: "low"}
    severity = severity_map.get(severity_ocsf, "unknown")

    host = m.group("host")
    prog = m.group("prog")
    msg = m.group("msg")

    try:
        event_time = datetime.strptime(m.group("timestamp"), "%b %d %H:%M:%S")
        event_time = event_time.replace(tzinfo=timezone.utc)
    except ValueError:
        event_time = datetime.now(timezone.utc)

    class_uid = OCSFClassUID.SECURITY_ALERT.value
    if facility == 2:  # mail
        class_uid = OCSFClassUID.EMAIL_ACTIVITY.value
    elif facility == 3:
        class_uid = OCSFClassUID.SECURITY_ALERT.value

    return OCSFEvent(
        uid=_uid(), record_index=0, time=event_time,
        category_uid=OCSFType.SECURITY.value, class_uid=class_uid,
        severity_id=_severity_id(severity), source=source_name, source_name=host,
        source_type=LogSourceType.SYSLOG.value, source_module="normalizer",
        event_type=prog, severity=severity,
        raw_data=line,
    )


# ── Router ────────────────────────────────────────────────────────────────────

def normalize(line: str, source_type: str, source_name: str = "") -> OCSFEvent:
    """
    Main entry point — route raw log line to the correct parser.
    source_type: LogSourceType value (e.g. "auditd", "nginx", "cloudflare")
    """
    parsers = {
        LogSourceType.AUDITD.value: parse_auditd,
        LogSourceType.NGINX.value: parse_nginx_access,
        LogSourceType.APACHE.value: parse_apache_access,
        LogSourceType.CADDY.value: parse_caddy_access,
        LogSourceType.CLOUDFLARE.value: parse_cloudflare,
        LogSourceType.GITHUB_AUDIT.value: parse_github_audit,
        LogSourceType.SYSMON.value: parse_sysmon,
        LogSourceType.AWS_CLOUDTRAIL.value: parse_cloudtrail,
        LogSourceType.SYSLOG.value: parse_syslog,
    }
    parser = parsers.get(source_type, parse_syslog)
    return parser(line, source_name or source_type)


if __name__ == "__main__":
    # Smoke tests
    tests = {
        LogSourceType.NGINX.value: '192.168.1.1 - - [10/Oct/2020:13:55:36 +0000] "GET /api/users HTTP/1.1" 200 1234 "http://ref.com" "Mozilla/5.0"',
        LogSourceType.CLOUDFLARE.value: '{"EdgeStartTimestamp": 1609459200000, "ClientIP": "203.0.113.50", "RequestMethod": "POST", "URI": "/login", "EdgeResponseStatus": 403}',
        LogSourceType.GITHUB_AUDIT.value: '{"action": "security.credentials.login", "actor": "alice", "actor_ip": "1.2.3.4", "created_at": "2025-01-01T00:00:00Z"}',
        LogSourceType.SYSLOG.value: '<34>Oct 15 10:00:01 webserver nginx[1234]: "GET /health HTTP/1.1"',
    }
    for stype, line in tests.items():
        ev = normalize(line, stype, "test")
        print(f"[{stype}] severity={ev.severity} class_uid={ev.class_uid} event={ev.event_type}")

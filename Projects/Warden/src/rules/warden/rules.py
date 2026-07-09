#!/usr/bin/env python3
"""Warden Detection Rules — structured rule definitions for all threat categories."""
from dataclasses import dataclass, field
from typing import Optional
from enum import Enum


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Category(str, Enum):
    PORT_SCAN = "port_scan"
    LATERAL_MOVEMENT = "lateral_movement"
    BEACONING = "beaconing"
    BRUTE_FORCE = "brute_force"
    DATA_EXFIL = "data_exfil"
    ARP_SPOOF = "arp_spoof"
    POLICY_VIOLATION = "policy_violation"
    MALWARE_COMM = "malware_comm"
    RECONNAISSANCE = "reconnaissance"
    PRIVILEGE_ESCALATION = "privilege_escalation"
    CREDENTIAL_ACCESS = "credential_access"
    COMMAND_CONTROL = "command_control"


@dataclass
class DetectionRule:
    """Structured detection rule for Warden IDS."""
    id: str
    name: str
    description: str
    category: str
    severity: str
    status: str = "active"
    protocol: Optional[str] = None
    ports: Optional[list[int]] = None
    threshold: Optional[int] = None
    window_seconds: Optional[int] = 300
    src_ips: Optional[list[str]] = None
    dst_ips: Optional[list[str]] = None
    regex_pattern: Optional[str] = None
    interval_tolerance_ms: Optional[float] = None
    mitre_tactics: list[str] = field(default_factory=list)
    mitre_techniques: list[str] = field(default_factory=list)
    test_case: Optional[str] = None
    created_by: str = "warden"
    votes: int = 0
    false_positive_tags: list[str] = field(default_factory=list)
    retention_days: int = 90


def load_rules() -> dict[str, DetectionRule]:
    """All active Warden detection rules keyed by rule ID."""
    return {r.id: r for r in WARDEN_RULES}


WARDEN_RULES: list[DetectionRule] = [

    # ── NETWORK RECONNAISSANCE ──────────────────────────────────────────────

    DetectionRule(
        id="wd-001", name="TCP Port Scan",
        description="Sequential connection attempts to many ports from same source — classic reconnaissance",
        category=Category.PORT_SCAN, severity=Severity.HIGH,
        threshold=15, window_seconds=60,
        mitre_tactics=["TA0009"], mitre_techniques=["T1046"],
        test_case="atomic -T T1046 -S 1",
        false_positive_tags=["legitimate_scan", "load_balancer_health"],
    ),
    DetectionRule(
        id="wd-002", name="Lateral Movement Sweep",
        description="Host scanning internal subnet with connections to many internal IPs — likely attacker pivoting",
        category=Category.LATERAL_MOVEMENT, severity=Severity.CRITICAL,
        threshold=20, window_seconds=120,
        mitre_tactics=["TA0008"], mitre_techniques=["T1021"],
        test_case="atomic -T T1021 --scan-internal",
        false_positive_tags=["legitimate_nmap", "network_admin"],
    ),
    DetectionRule(
        id="wd-010", name="ICMP Ping Sweep",
        description="Many ICMP echo requests from same source across internal subnet — host discovery",
        category=Category.RECONNAISSANCE, severity=Severity.MEDIUM,
        threshold=30, window_seconds=60,
        mitre_tactics=["TA0009"], mitre_techniques=["T1016"],
    ),
    DetectionRule(
        id="wd-011", name="SMB Share Enumeration",
        description="Excessive SMB tree connects from single host — attacker enumerating file shares",
        category=Category.RECONNAISSANCE, severity=Severity.HIGH,
        ports=[445, 139], threshold=25, window_seconds=120,
        mitre_tactics=["TA0009"], mitre_techniques=["T1135"],
        false_positive_tags=["backup_software", "vssadmin"],
    ),

    # ── BEACONING ───────────────────────────────────────────────────────────

    DetectionRule(
        id="wd-003", name="C2 Beaconing (Periodic Callback)",
        description="Regular periodic connections to same destination suggesting C2 callback interval",
        category=Category.BEACONING, severity=Severity.HIGH,
        interval_tolerance_ms=5000.0,
        mitre_tactics=["TA0011"], mitre_techniques=["T1071"],
        test_case="atomic -T T1071 --beacon",
        false_positive_tags=["ntp", "cron_job", "heartbeat"],
    ),
    DetectionRule(
        id="wd-020", name="Low-Entropy Beacon (Fixed Interval)",
        description="Connections at precise fixed intervals suggesting mechanical C2 rather than human browsing",
        category=Category.BEACONING, severity=Severity.HIGH,
        interval_tolerance_ms=500.0,  # very tight interval = mechanical
        mitre_tactics=["TA0011"], mitre_techniques=["T1071"],
    ),
    DetectionRule(
        id="wd-021", name="High-Frequency Outbound beacons",
        description="Unusual number of outbound connections to single remote — possible malware phoning home",
        category=Category.BEACONING, severity=Severity.CRITICAL,
        threshold=200, window_seconds=60,
        mitre_tactics=["TA0011"], mitre_techniques=["T1105"],
    ),
    DetectionRule(
        id="irg-008", name="HTTP Beacon (Suspicious User-Agent)",
        description="Periodic HTTP requests with suspicious or non-browser user-agent patterns",
        category=Category.BEACONING, severity=Severity.MEDIUM,
        threshold=5, window_seconds=60,
        mitre_tactics=["TA0011"], mitre_techniques=["T1071"],
        false_positive_tags=["curl", "wget", "python_requests"],
    ),

    # ── BRUTE FORCE ────────────────────────────────────────────────────────

    DetectionRule(
        id="wd-004", name="SSH Brute Force",
        description="Multiple failed SSH connections from same source — credential stuffing or brute force",
        category=Category.BRUTE_FORCE, severity=Severity.HIGH,
        ports=[22], threshold=10, window_seconds=120,
        mitre_tactics=["TA0006"], mitre_techniques=["T1110"],
        test_case="atomic -T T1110 --ssh",
        false_positive_tags=["ssh_keepalive", "git_hook"],
    ),
    DetectionRule(
        id="irg-007", name="RDP Brute Force",
        description="Many failed RDP connections from same source — ransomware initial access",
        category=Category.BRUTE_FORCE, severity=Severity.CRITICAL,
        ports=[3389], threshold=30, window_seconds=300,
        mitre_tactics=["TA0006"], mitre_techniques=["T1110"],
        test_case="atomic -T T1110 --rdp",
    ),
    DetectionRule(
        id="wd-030", name="FTP Brute Force",
        description="Multiple failed FTP connections — attacker trying to guess credentials",
        category=Category.BRUTE_FORCE, severity=Severity.HIGH,
        ports=[21], threshold=10, window_seconds=180,
        mitre_tactics=["TA0006"], mitre_techniques=["T1110"],
    ),
    DetectionRule(
        id="wd-031", name="SMB Brute Force",
        description="Many failed SMB session setups from same source — lateral movement credential attack",
        category=Category.BRUTE_FORCE, severity=Severity.CRITICAL,
        ports=[445, 139], threshold=20, window_seconds=180,
        mitre_tactics=["TA0006"], mitre_techniques=["T1110"],
        false_positive_tags=["smb_reconnect", "map_network_drive"],
    ),
    DetectionRule(
        id="wd-032", name="HTTP Basic Auth Brute Force",
        description="Many HTTP 401 responses to same endpoint — brute forcing http basic auth",
        category=Category.BRUTE_FORCE, severity=Severity.HIGH,
        ports=[80, 443, 8080, 8443], threshold=40, window_seconds=120,
        mitre_tactics=["TA0006"], mitre_techniques=["T1110"],
    ),

    # ── ARP / LAYER 2 ──────────────────────────────────────────────────────

    DetectionRule(
        id="wd-005", name="ARP Spoofing Detected",
        description="Multiple MAC addresses claimed for same IP within short window — possible ARP spoof / MITM",
        category=Category.ARP_SPOOF, severity=Severity.CRITICAL,
        threshold=3, window_seconds=60,
        mitre_tactics=["TA0004"], mitre_techniques=["T1557"],
    ),
    DetectionRule(
        id="wd-040", name="VLAN Hopping Attempt",
        description="802.1Q double-tag frames detected — attacker attempting VLAN bypass",
        category=Category.ARP_SPOOF, severity=Severity.HIGH,
        mitre_tactics=["TA0004"], mitre_techniques=["T1557"],
    ),

    # ── DATA EXFILTRATION ──────────────────────────────────────────────────

    DetectionRule(
        id="wd-006", name="DNS Exfiltration (Large TXT)",
        description="Large DNS TXT queries — common DNS tunneling technique for data exfiltration",
        category=Category.DATA_EXFIL, severity=Severity.HIGH,
        regex_pattern=r".{200,}",
        mitre_tactics=["TA0010"], mitre_techniques=["T1048"],
        test_case="atomic -T T1048 --dns-txt-exfil",
    ),
    DetectionRule(
        id="wd-050", name="DNS Fast-Flux Detection",
        description="DNS A record changes very rapidly — attacker rotating IPs to evade blacklists",
        category=Category.DATA_EXFIL, severity=Severity.HIGH,
        threshold=10, window_seconds=300,  # 10 unique A records in 5min
        mitre_tactics=["TA0011"], mitre_techniques=["T1568"],
    ),
    DetectionRule(
        id="wd-051", name="Large Outbound Data Transfer",
        description="Unusually large outbound transfer (>100MB in <5min) from a workstation — possible exfil",
        category=Category.DATA_EXFIL, severity=Severity.CRITICAL,
        threshold=100_000_000, window_seconds=300,
        mitre_tactics=["TA0010"], mitre_techniques=["T1048"],
        false_positive_tags=["cloud_backup", "system_update"],
    ),
    DetectionRule(
        id="wd-052", name="Non-Standard Port Data Exfil",
        description="Large data transfer on non-standard port (not 80/443/8080) — possible data exfil",
        category=Category.DATA_EXFIL, severity=Severity.HIGH,
        threshold=10_000_000, window_seconds=120,
        mitre_tactics=["TA0010"], mitre_techniques=["T1048"],
    ),
    DetectionRule(
        id="wd-053", name="SMB Exfil (Large File Read)",
        description="Unusually large SMB read from server to client in short time — possible data theft",
        category=Category.DATA_EXFIL, severity=Severity.HIGH,
        threshold=50_000_000, window_seconds=300,
        mitre_tactics=["TA0010"], mitre_techniques=["T1048"],
    ),

    # ── MALWARE / COMMAND & CONTROL ────────────────────────────────────────

    DetectionRule(
        id="wd-060", name="Known Malicious JA3 Hash",
        description="TLS client hello with known-malicious JA3 signature (Cobalt Strike, Emotet, Qakbot)",
        category=Category.MALWARE_COMM, severity=Severity.CRITICAL,
        mitre_tactics=["TA0011"], mitre_techniques=["T1071"],
    ),
    DetectionRule(
        id="wd-061", name="Dark Hotel DNS Callback",
        description="DNS queries to known-APT associated domains (ShadowPad, PlugX, DinodasRAT)",
        category=Category.MALWARE_COMM, severity=Severity.CRITICAL,
        mitre_tactics=["TA0011"], mitre_techniques=["T1071"],
    ),
    DetectionRule(
        id="wd-062", name="Timestomping (Mitre T1070.006)",
        description="File modification timestamps far in past — attacker anti-forensics",
        category=Category.MALWARE_COMM, severity=Severity.HIGH,
        mitre_tactics=["TA0005"], mitre_techniques=["T1070"],
    ),
    DetectionRule(
        id="wd-063", name="Scheduled Task Creation (Lateral Move)",
        description="Remote scheduled task creation on target — attacker establishing persistence",
        category=Category.MALWARE_COMM, severity=Severity.CRITICAL,
        ports=[445], threshold=5, window_seconds=120,
        mitre_tactics=["TA0003"], mitre_techniques=["T1053"],
    ),

    # ── DATABASE EXPOSURE ─────────────────────────────────────────────────

    DetectionRule(
        id="irg-006", name="Database Port External Exposure",
        description="Direct connection to database port (MySQL/Postgres/Mongo/Redis/ES) from non-private external IP",
        category=Category.PORT_SCAN, severity=Severity.HIGH,
        ports=[3306, 5432, 27017, 6379, 11211, 9200, 1521, 1433],
        mitre_tactics=["TA0007"], mitre_techniques=["T1018"],
        false_positive_tags=["monitoring_agent", "dba_workstation"],
    ),
    DetectionRule(
        id="wd-070", name="Redis AUTH Failure Spike",
        description="Multiple failed Redis AUTH commands — possible Redis brute force or exploit attempt",
        category=Category.BRUTE_FORCE, severity=Severity.HIGH,
        ports=[6379], threshold=20, window_seconds=120,
        mitre_tactics=["TA0006"], mitre_techniques=["T1110"],
    ),
    DetectionRule(
        id="wd-071", name="MongoDB NoAuth Access",
        description="Direct access to MongoDB without authentication — misconfiguration or attack",
        category=Category.PORT_SCAN, severity=Severity.HIGH,
        ports=[27017], threshold=5, window_seconds=60,
        mitre_tactics=["TA0006"], mitre_techniques=["T1110"],
    ),

    # ── POLICY VIOLATIONS ─────────────────────────────────────────────────

    DetectionRule(
        id="wd-080", name="Tor Exit Node Contact",
        description="Outbound connection to known Tor exit node — possible anonymization attempt or C2",
        category=Category.POLICY_VIOLATION, severity=Severity.HIGH,
        mitre_tactics=["TA0011"], mitre_techniques=["T1090"],
    ),
    DetectionRule(
        id="wd-081", name="Proxy Bypass Attempt",
        description="Direct connection to known proxy/VPN anonymizer services",
        category=Category.POLICY_VIOLATION, severity=Severity.MEDIUM,
        mitre_tactics=["TA0011"], mitre_techniques=["T1090"],
    ),
    DetectionRule(
        id="wd-082", name="Cryptomining Pool Contact",
        description="Connection to known cryptomining pool IP range — cryptojacking",
        category=Category.POLICY_VIOLATION, severity=Severity.HIGH,
        mitre_tactics=["TA0010"], mitre_techniques=["T1496"],
    ),
    DetectionRule(
        id="wd-083", name="IRC Botnet C2 Contact",
        description="Outbound connection to port 6667/6697 with IRC protocol — classic botnet C2",
        category=Category.COMMAND_CONTROL, severity=Severity.CRITICAL,
        ports=[6667, 6697], threshold=5, window_seconds=60,
        mitre_tactics=["TA0011"], mitre_techniques=["T1071"],
    ),
    DetectionRule(
        id="wd-084", name="P2P Botnet Detection (non-HTTP on 80/443)",
        description="Non-HTTP traffic on port 80/443 with suspicious content-length patterns — RAT P2P",
        category=Category.COMMAND_CONTROL, severity=Severity.CRITICAL,
        ports=[80, 443], threshold=50, window_seconds=60,
        mitre_tactics=["TA0011"], mitre_techniques=["T1092"],
    ),
]
"""WARDEN - Shared event models."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class ProbeType(str, Enum):
    """Type of eBPF probe."""
    SYSCALL = "syscall"
    NETWORK = "network"
    FILE = "file"


class EventType(str, Enum):
    """Category of event."""
    FILE = "file"
    PROCESS = "process"
    NETWORK = "network"
    AUTH = "auth"


class Severity(str, Enum):
    """Alert severity level."""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


@dataclass
class Event:
    """A syscall/network event captured by WARDEN."""
    timestamp: datetime
    probe_type: ProbeType
    event_type: EventType
    severity: str = "info"
    
    # Process info
    pid: int = 0
    ppid: int = 0
    uid: int = 0
    cwd: str = ""
    
    # File info
    filename: str = ""
    
    # Network info
    dest_ip: str = ""
    dest_port: int = 0
    
    # Execution info
    syscall: str = ""
    args: list[str] = field(default_factory=list)
    
    # Rule matching
    matched_rules: list[str] = field(default_factory=list)
    
    # Optional event ID
    id: Optional[str] = None
    
    def to_dict(self) -> dict:
        """Convert to dictionary."""
        return {
            "id": self.id,
            "timestamp": self.timestamp.isoformat(),
            "probe_type": self.probe_type.value if isinstance(self.probe_type, Enum) else self.probe_type,
            "event_type": self.event_type.value if isinstance(self.event_type, Enum) else self.event_type,
            "severity": self.severity,
            "pid": self.pid,
            "ppid": self.ppid,
            "uid": self.uid,
            "cwd": self.cwd,
            "filename": self.filename,
            "dest_ip": self.dest_ip,
            "dest_port": self.dest_port,
            "syscall": self.syscall,
            "args": self.args,
            "matched_rules": self.matched_rules,
        }
    
    @classmethod
    def from_dict(cls, d: dict) -> "Event":
        """Create from dictionary."""
        timestamp = d.get("timestamp")
        if isinstance(timestamp, str):
            timestamp = datetime.fromisoformat(timestamp)
        elif timestamp is None:
            timestamp = datetime.now()
        
        probe_type = d.get("probe_type")
        if isinstance(probe_type, str):
            probe_type = ProbeType(probe_type)
        
        event_type = d.get("event_type")
        if isinstance(event_type, str):
            event_type = EventType(event_type)
        
        return cls(
            id=d.get("id"),
            timestamp=timestamp,
            probe_type=probe_type or ProbeType.SYSCALL,
            event_type=event_type or EventType.FILE,
            severity=d.get("severity", "info"),
            pid=int(d.get("pid", 0)),
            ppid=int(d.get("ppid", 0)),
            uid=int(d.get("uid", 0)),
            cwd=d.get("cwd", ""),
            filename=d.get("filename", ""),
            dest_ip=d.get("dest_ip", ""),
            dest_port=d.get("dest_port", 0),
            syscall=d.get("syscall", ""),
            args=d.get("args", []),
            matched_rules=d.get("matched_rules", []),
        )

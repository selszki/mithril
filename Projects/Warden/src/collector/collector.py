"""WARDEN - Userspace eBPF Collector using BCC Python bindings."""

import logging
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable, Optional

try:
    from bcc import BPF
except ImportError:
    BPF = None  # BCC not installed, will raise on attach

from events import Event, EventType, ProbeType


logger = logging.getLogger(__name__)


@dataclass
class ProbeConfig:
    """Configuration for a single BPF probe."""
    bpf_file: str
    event_type: EventType
    map_name: str
    raw_handler: Callable[[Any, int, Any], Optional[Event]]


class BPFEventConverter:
    """Converts raw BPF struct data to Event objects."""

    @staticmethod
    def parse_openat(data: bytes) -> Event:
        """Parse openat event from BPF struct."""
        import struct
        
        # openat_event struct layout
        # timestamp(8), pid(4), ppid(4), uid(4), cwd(256), filename(256), flags(4), mode(4)
        fmt = "<IIII256s256sII"
        try:
            parts = struct.unpack_from(fmt, data)
            return Event(
                timestamp=datetime.fromtimestamp(parts[0] / 1e9),
                probe_type=ProbeType.SYSCALL,
                event_type=EventType.FILE,
                pid=parts[1],
                ppid=parts[2],
                uid=parts[3],
                cwd=parts[4].decode('utf-8', errors='replace').rstrip('\x00'),
                filename=parts[5].decode('utf-8', errors='replace').rstrip('\x00'),
                args=[],
                severity="info",
            )
        except struct.error:
            return Event(
                timestamp=datetime.now(),
                probe_type=ProbeType.SYSCALL,
                event_type=EventType.FILE,
                severity="info",
            )

    @staticmethod
    def parse_execve(data: bytes) -> Event:
        """Parse execve event from BPF struct."""
        import struct
        
        # execve_event struct layout
        # timestamp(8), pid(4), ppid(4), uid(4), filename(256), args[12][256], arg_count(4)
        fmt = "<IIII256s"
        try:
            parts = struct.unpack_from(fmt, data)
            return Event(
                timestamp=datetime.fromtimestamp(parts[0] / 1e9),
                probe_type=ProbeType.SYSCALL,
                event_type=EventType.PROCESS,
                pid=parts[1],
                ppid=parts[2],
                uid=parts[3],
                cwd="",
                filename=parts[4].decode('utf-8', errors='replace').rstrip('\x00'),
                args=[],
                severity="info",
            )
        except struct.error:
            return Event(
                timestamp=datetime.now(),
                probe_type=ProbeType.SYSCALL,
                event_type=EventType.PROCESS,
                severity="info",
            )

    @staticmethod
    def parse_connect(data: bytes) -> Event:
        """Parse connect event from BPF struct."""
        import struct
        
        # connect_event struct layout
        # timestamp(8), pid(4), ppid(4), uid(4), family(4), sport(2), dport(2), daddr_ipv4(4), ...
        fmt = "<IIIIIHHIHHHHH"
        try:
            parts = struct.unpack_from(fmt, data)
            return Event(
                timestamp=datetime.fromtimestamp(parts[0] / 1e9),
                probe_type=ProbeType.NETWORK,
                event_type=EventType.NETWORK,
                pid=parts[1],
                ppid=parts[2],
                uid=parts[3],
                dest_ip=str(parts[7]),
                dest_port=parts[6],
                severity="info",
            )
        except struct.error:
            return Event(
                timestamp=datetime.now(),
                probe_type=ProbeType.NETWORK,
                event_type=EventType.NETWORK,
                severity="info",
            )

    @staticmethod
    def parse_socket(data: bytes) -> Event:
        """Parse socket event from BPF struct."""
        import struct
        
        fmt = "<IIIIIII"
        try:
            parts = struct.unpack_from(fmt, data)
            return Event(
                timestamp=datetime.fromtimestamp(parts[0] / 1e9),
                probe_type=ProbeType.NETWORK,
                event_type=EventType.NETWORK,
                pid=parts[1],
                ppid=parts[2],
                uid=parts[3],
                severity="info",
            )
        except struct.error:
            return Event(
                timestamp=datetime.now(),
                probe_type=ProbeType.NETWORK,
                event_type=EventType.NETWORK,
                severity="info",
            )

    @staticmethod
    def parse_generic(data: bytes, event_type: EventType) -> Event:
        """Parse generic event with basic struct."""
        import struct
        
        fmt = "<IIII"
        try:
            parts = struct.unpack_from(fmt, data)
            return Event(
                timestamp=datetime.fromtimestamp(parts[0] / 1e9) if parts[0] > 0 else datetime.now(),
                probe_type=ProbeType.SYSCALL,
                event_type=event_type,
                pid=parts[1],
                ppid=parts[2],
                uid=parts[3],
                severity="info",
            )
        except struct.error:
            return Event(
                timestamp=datetime.now(),
                probe_type=ProbeType.SYSCALL,
                event_type=event_type,
                severity="info",
            )


class Collector:
    """Userspace eBPF collector using BCC."""

    def __init__(
        self,
        bpf_programs: dict[str, str],
        buffer_size: int = 4096,
        flush_interval: int = 5,
    ):
        """Initialize collector with BPF program paths.

        Args:
            bpf_programs: Dict mapping probe name to BPF .c file path
            buffer_size: BPF perf buffer size
            flush_interval: Seconds between buffer flushes
        """
        self.bpf_programs = bpf_programs
        self.buffer_size = buffer_size
        self.flush_interval = flush_interval
        
        self._bpf: Optional[BPF] = None
        self._events: list[Event] = []
        self._events_lock = threading.Lock()
        self._running = False
        self._poll_thread: Optional[threading.Thread] = None
        self._start_time = time.time()
        self._events_collected = 0
        
        # Event callback handlers
        self._event_handlers: list[Callable[[Event], None]] = []

    def _init_bpf(self) -> None:
        """Initialize BCC BPF object."""
        if BPF is None:
            raise RuntimeError("BCC not installed. Install with: pip install bcc")
        
        # Read BPF source files and load
        bpf_texts = {}
        for name, path in self.bpf_programs.items():
            with open(path, 'r') as f:
                bpf_texts[name] = f.read()
        
        # Combine all BPF programs into single module
        combined = self._combine_bpf_programs(bpf_texts)
        self._bpf = BPF(text=combined)

    def _combine_bpf_programs(self, texts: dict[str, str]) -> str:
        """Combine multiple BPF programs into one module."""
        sections = []
        
        for name, text in texts.items():
            sections.append(text)
        
        return "\n".join(sections)

    def _attach_probes(self) -> None:
        """Attach BPF programs to kernel probes."""
        if self._bpf is None:
            return
        
        # Attach syscall enter tracepoints
        try:
            self._bpf.attach_tracepoint(tp="raw_syscalls:sys_enter", probe_fn="trace_sys_enter_openat")
        except Exception as e:
            logger.warning("Could not attach openat probe: %s", e)
        
        try:
            self._bpf.attach_tracepoint(tp="raw_syscalls:sys_enter", probe_fn="trace_sys_enter_execve")
        except Exception as e:
            logger.warning("Could not attach execve probe: %s", e)
        
        try:
            self._bpf.attach_tracepoint(tp="raw_syscalls:sys_enter", probe_fn="trace_sys_enter_connect")
        except Exception as e:
            logger.warning("Could not attach connect probe: %s", e)
        
        try:
            self._bpf.attach_tracepoint(tp="raw_syscalls:sys_enter", probe_fn="trace_sys_enter_socket")
        except Exception as e:
            logger.warning("Could not attach socket probe: %s", e)
        
        try:
            self._bpf.attach_tracepoint(tp="raw_syscalls:sys_enter", probe_fn="trace_sys_enter_write")
        except Exception as e:
            logger.warning("Could not attach write probe: %s", e)
        
        # Attach network probes via kprobes
        try:
            self._bpf.attach_kprobe(event="tcp_sendmsg", fn_name="kprobe_tcp_sendmsg")
        except Exception as e:
            logger.warning("Could not attach tcp_sendmsg kprobe: %s", e)
        
        try:
            self._bpf.attach_kprobe(event="tcp_recvmsg", fn_name="kprobe_tcp_recvmsg")
        except Exception as e:
            logger.warning("Could not attach tcp_recvmsg kprobe: %s", e)

    def _open_perf_buffers(self) -> None:
        """Open perf buffers for BPF events."""
        if self._bpf is None:
            return
        
        # Open perf buffers for each event type
        for map_name, event_type in [
            ("openat_events", EventType.FILE),
            ("execve_events", EventType.PROCESS),
            ("connect_events", EventType.NETWORK),
            ("socket_events", EventType.NETWORK),
            ("write_events", EventType.FILE),
            ("dns_events", EventType.NETWORK),
            ("net_events", EventType.NETWORK),
            ("transfer_events", EventType.NETWORK),
        ]:
            try:
                self._bpf.open_perf_buffer(map_name, self._makePerfBufferCallback(event_type))
            except Exception as e:
                logger.debug("Could not open perf buffer %s: %s", map_name, e)

    def _make_perf_buffer_callback(self, event_type: EventType) -> Callable[[Any, int, Any], None]:
        """Create a perf buffer callback for the given event type."""
        def callback(data: bytes, size: int, cpu: int) -> None:
            try:
                event = BPFEventConverter.parse_generic(data, event_type)
                self._handle_event(event)
            except Exception as e:
                logger.debug("Error parsing BPF event: %s", e)
        
        return callback

    def _handle_event(self, event: Event) -> None:
        """Handle a collected event."""
        with self._events_lock:
            self._events.append(event)
            self._events_collected += 1
            
            # Keep only last 10000 events in memory
            if len(self._events) > 10000:
                self._events = self._events[-10000:]
        
        # Notify handlers
        for handler in self._event_handlers:
            try:
                handler(event)
            except Exception as e:
                logger.warning("Event handler error: %s", e)

    def register_event_handler(self, handler: Callable[[Event], None]) -> None:
        """Register a handler to be called for each event."""
        self._event_handlers.append(handler)

    def start(self) -> None:
        """Start the collector."""
        if self._running:
            return
        
        self._init_bpf()
        self._attach_probes()
        self._open_perf_buffers()
        
        self._running = True
        self._start_time = time.time()
        
        # Start poll thread
        self._poll_thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._poll_thread.start()
        
        logger.info("Collector started")

    def _poll_loop(self) -> None:
        """Poll loop for perf buffer events."""
        while self._running:
            try:
                if self._bpf:
                    self._bpf.perf_buffer_poll(timeout=100)
            except Exception as e:
                logger.debug("Perf buffer poll error: %s", e)

    def stop(self) -> None:
        """Stop the collector."""
        self._running = False
        if self._poll_thread:
            self._poll_thread.join(timeout=5)
        if self._bpf:
            self._bpf.cleanup()
        logger.info("Collector stopped")

    def get_events(
        self,
        limit: int = 100,
        event_type: Optional[EventType] = None,
        severity: Optional[str] = None,
    ) -> list[Event]:
        """Get recent events.

        Args:
            limit: Maximum number of events to return
            event_type: Filter by event type
            severity: Filter by severity

        Returns:
            List of recent events
        """
        with self._events_lock:
            events = self._events[-limit:] if limit > 0 else self._events[:]
        
        if event_type:
            events = [e for e in events if e.event_type == event_type]
        if severity:
            events = [e for e in events if e.severity == severity]
        
        return events

    def get_stats(self) -> dict[str, Any]:
        """Get collector statistics."""
        with self._events_lock:
            count = len(self._events)
            collected = self._events_collected
        
        uptime = time.time() - self._start_time
        events_per_second = collected / uptime if uptime > 0 else 0.0
        
        return {
            "uptime_seconds": uptime,
            "events_in_memory": count,
            "events_collected_total": collected,
            "events_per_second": events_per_second,
            "active_probes": list(self.bpf_programs.keys()),
        }

    def clear_events(self) -> None:
        """Clear all events from memory."""
        with self._events_lock:
            self._events.clear()

    @property
    def is_running(self) -> bool:
        """Check if collector is running."""
        return self._running

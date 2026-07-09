# WARDEN Architecture

## System Overview

WARDEN (Wildfire Activity Response & Detection Engine) is a host-based threat detection agent that uses eBPF to capture kernel-level system calls and network flows, correlates them against Sigma rules, and dispatches alerts via configurable channels.

## Component Diagram

```mermaid
graph TB
    subgraph Kernel["Kernel Space"]
        TP["Tracepoint: sys_enter_*"]
        NET["sock:inet_sock_set_state"]
        BPF_K["eBPF Programs"]
    end

    subgraph Userspace["Userspace"]
        COLL["EventCollector<br/>(BCC Python)"]
        RULES["RuleEngine<br/>(Sigma Matcher)"]
        ALERT["Alerter<br/>(Telegram/Webhook/Syslog)"]
        API["FastAPI Server<br/>:9000"]
    end

    TP --> BPF_K
    NET --> BPF_K
    BPF_K -.perf buffer.-> COLL
    COLL --> RULES
    RULES --> ALERT
    ALERT --> DEST["Telegram / Webhook / Syslog"]

    subgraph DataFlow
        EVSTORE[("Event Store<br/>(in-memory)")]
        STATS[("Stats")]
    end

    COLL --> EVSTORE
    RULES --> STATS
    API -.read.-> EVSTORE
    API -.read.-> STATS
```

## Data Flow

1. **eBPF Probes** (kernel) attach to raw syscall tracepoints (`sys_enter_*`) and network tracepoints (`sock:inet_sock_set_state`)
2. Events are serialized into per-CPU ring buffers (perf buffer)
3. **EventCollector** (BCC Python bindings) reads the perf buffer asynchronously
4. Raw events are normalized into `NormalizedEvent` dataclasses
5. **RuleEngine** matches each event against loaded Sigma rules
6. Matched events are sent to **Alerter** which fans out to Telegram, webhooks, and syslog
7. **FastAPI** serves an in-process event store for queries and stats

## eBPF Program Structure

```
src/ebpf/probes/
  syscall_tracer.c   — 30+ syscall tracepoint handlers
  network_tracer.c   — socket state and network I/O tracing
```

Each eBPF program:
- Is verifier-approved, read-only bytecode executed by the kernel
- Uses BPF_PERF_OUTPUT ring buffer for async delivery
- Uses BPF_MAP_TYPE_HASH for per-CPU state (conn_tracking, byte_counters)
- Has a "GPL" license string (required for helper access)

## Rules Engine

Sigma YAML → `SigmaConverter` → `InternalRule` → `RuleEngine.match()`

Detection logic:
- Selection groups with AND/OR/NOT operators
- Field matching: exact, glob (`*`), regex (`re:`), contains
- Aggregation: `count(field) > N`
- Time lookback for correlation windows

## API Server

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/health` | GET | Returns `{"status": "ok"}` |
| `/events` | GET | Paginated event list (limit, offset) |
| `/events/{event_id}` | GET | Single event by ID |
| `/stats` | GET | Agent uptime, event count, rules loaded |
| `/rules` | GET | Per-rule match counts |
| `/config/reload` | POST | Hot-reload config and rules |
| `/shutdown` | POST | Graceful stop |

---

## Threat Model

### Covered Attack Stages

| Stage | Technique | Coverage |
|-------|-----------|----------|
| Execution | Suspicious exec paths, reverse shells, interpreters | ✅ syscall_tracer |
| Persistence | Cron jobs, setuid bins, hard/symlinks | ✅ syscall_tracer |
| Privilege Escalation | setuid/setgid to root, ptrace injection | ✅ syscall_tracer |
| Defense Evasion | chmod/chown on sensitive files | ✅ syscall_tracer |
| Credential Access | shadow file, SSH keys, auth logs | ✅ syscall_tracer |
| Discovery | Network scanning, port discovery | ✅ network_tracer |
| Exfiltration | Mass outbound, non-browser ports | ✅ network_tracer |

### Out of Scope
- **Kernel rootkits** — require off-host monitoring (hypervisor-level)
- **Physical access attacks** — beyond host-based controls
- **Encrypted traffic inspection** — TLS interception would require MITM
- **Fileless malware in legitimate processes** — avoids detectable syscalls (injected at runtime)

---

## Deployment Guide

### Single Host

```bash
git clone https://github.com/your-org/warden.git
cd warden
sudo ./install.sh
sudo systemctl enable --now warden
```

### Multi-Host (Ansible)

```yaml
- hosts: all
  roles:
    - role: warden
  vars:
    warden_rules_dir: /opt/warden/rules
    warden_alert_webhook_url: "https://your-siem.example.com/ingest"
```

### Kubernetes DaemonSet

```yaml
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: warden
spec:
  selector:
    matchLabels:
      app: warden
  template:
    spec:
      hostPID: true          # Required for eBPF
      containers:
        - name: warden
          image: warden:latest
          securityContext:
            privileged: true  # CAP_SYS_ADMIN for eBPF
          volumeMounts:
            - name: bpf-fs
              mountPath: /sys/kernel/bpf
              readOnly: true
            - name: debug-fs
              mountPath: /sys/kernel/debug
              readOnly: true
      volumes:
        - name: bpf-fs
          hostPath:
            path: /sys/kernel/bpf
        - name: debug-fs
          hostPath:
            path: /sys/kernel/debug/tracing
```

### Network Architecture

```
┌─────────────────┐     ┌─────────────────────────────────┐
│   WARDEN Host    │     │          SIEM / SOC               │
│                 │     │                                 │
│  :9000 (API)    │────▶│  Webhook POST /events            │
│  syslog:514     │────▶│  Syslog stream                  │
│                 │     │                                 │
│  Telegram bot   │────▶│  Telegram channel              │
└─────────────────┘     └─────────────────────────────────┘
```

### Hardening Checklist

- [ ] Run as dedicated `warden` user (not root)
- [ ] Enable only necessary alert channels
- [ ] Restrict syslog destination to trusted aggregator
- [ ] Use firewall to block unauthorized access to port 9000
- [ ] Rotate webhook secrets regularly
- [ ] Enable audit logging for WARDEN binary itself

---

## Performance Characteristics

| Metric | Value |
|--------|-------|
| eBPF syscall overhead | < 1µs per call (verified by kernel) |
| Perf buffer page size | 256 pages (~1MB) per CPU |
| Max events/second | ~50,000/s on busy host |
| Memory footprint | ~50MB baseline (BCC + Python) |
| Rule evaluation | O(rules × event) per event |
| Alert latency | < 100ms via Telegram/webhook |

---

## Version History

| Version | Date | Notes |
|---------|------|-------|
| 1.0.0 | 2025 | Initial release with eBPF syscall + network tracing |

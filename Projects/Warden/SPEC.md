# WARDEN — Self-Hosted eBPF Host Intrusion Detection System

## What is Warden?

WARDEN is a self-hosted, eBPF-based host intrusion detection system (HIDS) that provides real-time visibility into system call activity on a host. It is the "defense in depth" layer — sitting directly on the host, watching syscalls, and alerting on suspicious patterns without sending telemetry to a cloud SIEM.

## What WARDEN Is NOT

- **NOT a Network IDS** — WARDEN monitors host-level syscalls, not network packet inspection (use Suricata for network IDS)
- **NOT a SIEM** — WARDEN is an agent, not a aggregation platform (use Argus for threat intelligence correlation)
- **NOT a log aggregator** — WARDEN captures syscall events in real-time, not parsing historical logs
- **NOT cloud-dependent** — All processing happens on-host; no telemetry leaves the host without explicit user action

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                         KERNEL SPACE                            │
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐   │
│  │ syscall_trace│  │network_trace│  │    file_tracer        │   │
│  │    (eBPF)    │  │    (eBPF)    │  │       (eBPF)          │   │
│  └──────┬───────┘  └──────┬───────┘  └──────────┬───────────┘   │
│         │                  │                     │               │
│         └──────────────────┼─────────────────────┘               │
│                            │ BPF perf ring buffer               │
└────────────────────────────┼────────────────────────────────────┘
                             │
┌────────────────────────────┼────────────────────────────────────┐
│                      USERSPACE                                   │
│  ┌────────────────────────┴────────────────────────────────┐   │
│  │              COLLECTOR (BCC Python bindings)             │   │
│  │   - Attaches BPF programs to kernel probes               │   │
│  │   - Buffers events from ring buffer                     │   │
│  │   - Parses raw BPF data into structured events          │   │
│  └─────────────────────────┬──────────────────────────────┘   │
│                            │                                    │
│  ┌────────────────────────┴──────────────────────────────┐   │
│  │              RULE ENGINE                               │   │
│  │   - Loads Sigma YAML rules                              │   │
│  │   - Matches events against detection rules             │   │
│  │   - Produces alerts on match                            │   │
│  └─────────────────────────┬──────────────────────────────┘   │
│                            │                                    │
│  ┌────────────────────────┴──────────────────────────────┐   │
│  │              ALERTER                                   │   │
│  │   - Telegram notifications                             │   │
│  │   - Webhook delivery                                   │   │
│  │   - Syslog output                                      │   │
│  └───────────────────────────────────────────────────────┘   │
│                            │                                    │
│  ┌────────────────────────┴──────────────────────────────┐   │
│  │              REST API (FastAPI)                       │   │
│  │   - /health, /events, /stats, /config/reload          │   │
│  └───────────────────────────────────────────────────────┘   │
└───────────────────────────────────────────────────────────────┘
```

## Threat Model

### What WARDEN Defends Against

| Threat Category | Examples | Detection Method |
|----------------|----------|-----------------|
| **Process Execution** | Suspicious execve calls, bash reverse shells | execve syscall tracing |
| **File Tampering** | /etc/passwd modification, SSH key injection | openat/write tracing on sensitive paths |
| **Credential Access** | /etc/shadow reads, SSH agent hijacking | File and socket access patterns |
| **Network Exfiltration** | Large outbound data, unusual ports | connect/socket syscall monitoring |
| **Persistence** | Cron jobs, rc.local modification, new SUID binaries | File creation + exec patterns |

### What WARDEN Cannot Detect

- **Kernel rootkits** — If the kernel is compromised, eBPF probes can be subverted
- **Encrypted payloads** — WARDEN sees syscalls, not decryption of encrypted tunnels
- **Pre-boot attacks** — Firmware-level compromises occur before the OS loads
- **Hardware-level compromises** — DMA attacks, cold boot attacks
- **Attacks from within other VMs** (multi-tenant environments) — Only sees host-level events

## MITHRIL Checklist Compliance

| Question | Answer |
|----------|--------|
| Does this increase individual sovereignty? | **YES** — All telemetry stays on-host; user controls their own detection data |
| Does AI augment rather than replace human judgment? | **YES** — WARDEN surfaces raw events; humans (or Argus) make detection decisions |
| Are there multiple layers of defense? | **YES** — eBPF probe → collector → rule engine → alerter → Telegram |
| Could this be open source? | **YES** — AGPL license, all code in `/src`, no closed binaries |
| What is the failure mode? | If WARDEN is compromised, attacker can disable probes; mitigate with integrity monitoring |

## Data Flows

### Event Collection Flow
```
Kernel syscall (openat, execve, connect, ...)
    → eBPF probe fires (BPF_KPROBE)
    → Event serialized into perf ring buffer
    → Userspace collector reads buffer (BCC perf_buffer callback)
    → Event parsed into Event dataclass
    → Event sent to rule engine
```

### Alert Flow
```
Rule engine match (Sigma rule condition == true)
    → Alert created with metadata
    → Alert deduplication check (1 alert per rule per 5 min)
    → Alerter dispatch
        → Telegram: POST to Bot API
        → Webhook: HTTP POST to configured URL
        → Syslog: /dev/log via Python syslog handler
```

## API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Agent health check (uptime, active probes) |
| GET | `/events` | List recent events (filterable by severity, probe_type, limit) |
| GET | `/events/{event_id}` | Single event detail |
| GET | `/stats` | Aggregate statistics |
| POST | `/config/reload` | Reload rules from disk without restart |

## Configuration

All configuration via `/etc/warden/warden.yaml`:

```yaml
warden:
  probe_mode: [syscall, network, file]
  buffer_size: 4096
  flush_interval: 5
  rules_dir: /etc/warden/rules

alert:
  telegram:
    enabled: true
    chat_id: "${TELEGRAM_CHAT_ID}"
    bot_token: "${TELEGRAM_BOT_TOKEN}"
  webhook:
    enabled: false
    url: ""

log:
  level: INFO
  file: /var/log/warden/warden.log
```

## Sigma Rule Format

Warden uses a Sigma-compatible YAML rule format:

```yaml
title: Suspicious execve of bash
id: sigma_process_malware_001
status: stable
description: Detects execution of bash with suspicious flags
author: WARDEN
date: 2024-01-15
tags:
  - attack.execution
  - attack.t1059

detection:
  selection:
    syscall: execve
    args|contains: "/bin/bash"
    args|contains: "-c"
  condition: selection

level: high
```

## Deployment

Warden is designed for self-hosting on Linux hosts (kernel 5.8+ with BPF CO-RE).

Supported platforms:
- Ubuntu 22.04+
- Debian 12+
- Fedora 38+
- RHEL 9+

Requirements:
- Linux kernel 5.8+ with BTF and BPF CO-RE
- BCC (BPF Compiler Collection) Python bindings
- Python 3.11+
-clang for eBPF compilation

## License

Dual license: AGPL (open source) / Commercial (Mithril Security Cooperative)

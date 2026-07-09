# IronGate — DEPRECATED → ARCHIVED

> ⚠️ **IronGate has been archived.** All IronGate detection rules (irg-*) are now part of **Warden** `0.2.0+`. IronGate is no longer maintained.

**If you're looking for IronGate functionality, use Warden instead.**
See: `../Warden/SPEC.md`

---

## Migration Reference

All IronGate rules are active in Warden under the same logic:

| IronGate | Warden |
|----------|--------|
| `irg-001` TCP Port Scan | `wd-001` |
| `irg-002` Lateral Movement | `wd-002` |
| `irg-003` C2 Beaconing | `wd-003` |
| `irg-004` SSH Brute Force | `wd-004` |
| `irg-005` DNS Exfiltration | `wd-006` |
| `irg-006` Database Port | `irg-006` |
| `irg-007` RDP Brute Force | `irg-007` |
| `irg-008` HTTP Beacon | `irg-008` |
| ARP spoofing | `wd-005` |

---

## Archive Notice

IronGate was a lightweight host IDS using eBPF for host-level network visibility.
It has been superseded by the merged Warden product, which includes all IronGate rules
plus additional Warden-native detection (ARP spoof, lateral movement sweep, C2 beaconing).

This directory is preserved for historical reference only.
All source files are marked `# ARCHIVED — see ../Warden/`.

---

*Archived: 2026-05-04 | Successor: ../Warden/*
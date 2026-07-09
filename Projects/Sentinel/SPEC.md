# Sentinel — Privacy-First SIEM for Small Orgs
## Product Spec

> Self-hosted Security Information and Event Management for co-ops, nonprofits, and activist orgs. All SIEMs are enterprise. This one isn't. Ingests from 50+ sources, correlates anomalies, surfaces actionable alerts. No vendor lock-in. No sales team. No data harvesting.

## MITHRIL Design Checklist
1. **Sovereignty**: All data stays on the org's own server — zero telemetry to third parties
2. **AI augmentation**: Anomaly scoring and correlation assist analysts, not replace them
3. **Defense in depth**: Layered detection — raw logs → normalized → correlated → alerted
4. **Open by default**: Open detection rule repo (Sigma rules), community contributions welcome
5. **Self-hostable**: Single Docker deployment, no cloud dependency

## Architecture
- Log collection: Agent (auditd, osquery, Sysmon, cloud logs) → encrypted forward
- Normalization: OCSF (Open Cybersecurity Schema Framework) — vendor-neutral
- Storage: SQLite (small org) or TimescaleDB (scaling)
- Detection: Sigma rules + custom YARA-like detection
- Alerting: Telegram, PagerDuty, email
- Correlation engine: timeline stitching + anomaly scoring
- Dashboard: React (self-hosted Grafana alternative)

## Log Sources (v1)
- Linux auditd, macOS/OpenBSM
- Windows Sysmon + Event Viewer
- Nginx, Apache, Caddy access logs
- Cloudflare / AWS CloudTrail
- GitHub audit logs
- PostgreSQL, MySQL query logs
- Nextcloud, Mattermost

## Pricing
- Free self-hosted (any org)
- Sponsored tier: free for qualifying nonprofits/press orgs
- Co-op pricing: $49/mo small (< 10 users), $199/mo growing (10-50 users)

## Differentiation
- Schema: OCSF (not vendor lock-in)
- Community: Open detection rule repo (Sigma rules, contribution guide)
- Privacy: All data stays on your server, no telemetry
- Pricing: No enterprise sales — transparent public pricing, nonprofit discounts

## Module Structure
```
src/
  collectors/       # Log source adapters (syslog, file, API)
  normalizer/       # OCSF normalization per source type
  storage/          # SQLite/TimescaleDB backend
  detection/        # Sigma rule engine + anomaly correlation
  api/              # FastAPI: query, search, alerts, config
  alerts/           # Alert routing (Telegram, email, PagerDuty)
  dashboard/       # React dashboard routes (zo.space)
  shared/           # OCSF models, utilities
```

## Database Schema
- `events`: normalized OCSF events (time, source, class_uid, actor, object, severity)
- `detection_rules`: Sigma rules with metadata (name, tags, severity, status)
- `alerts`: triggered alerts (rule_id, event_ids, severity, created_at, status)
- `alert_timeline`: correlated event chains for an alert
- `sources`: registered log sources (name, type, last_seen, status)
- `correlation_rules`: timeline correlation rules (window, threshold, conditions)

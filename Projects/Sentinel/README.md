# Sentinel — Privacy-First SIEM

> Self-hosted Security Information and Event Management for co-ops, nonprofits, and activist organizations. No vendor lock-in. No data harvesting. No sales team.

## Architecture

- **Normalization**: OCSF (Open Cybersecurity Schema Framework) — vendor-neutral
- **Storage**: SQLite (small org, default) or TimescaleDB (scaling)
- **Detection**: Sigma rules + custom correlation rules
- **Alerting**: Telegram, PagerDuty, email

## Quick Start

```bash
pip install -e .
python -m api.main                    # Start API on port 8021
SENTINEL_DB=/tmp/sentinel.db python -m storage.sqlite_backend  # Init DB
```

## Log Sources (v1)

- Linux auditd, macOS/OpenBSM
- Windows Sysmon + Event Viewer
- Nginx, Apache, Caddy access logs
- Cloudflare / AWS CloudTrail
- GitHub audit logs
- PostgreSQL, MySQL query logs
- Nextcloud, Mattermost

## API

```
GET  /health              → service health
POST /ingest              → ingest raw log (auto-detect source type)
GET  /events              → query events (filter by source, severity, time)
GET  /events/search       → full-text search
GET  /alerts              → list alerts
PATCH /alerts/{id}       → update alert status
GET  /rules               → list detection rules
POST /rules               → add custom rule
GET  /sources             → list configured log sources
GET  /stats               → dashboard summary
```

## MITHRIL Design Checklist

- **Sovereignty**: All data stays on your server, no telemetry
- **AI as amplifier**: Detection rules are community-curated, not auto-generated
- **Defense in depth**: OCSF normalization + Sigma rules + correlation engine
- **Open by default**: Detection rule repo is community-contributable
- **Self-hostable**: Single Docker container or bare metal

## License

AGPL (open) / Commercial (dual-license) — Mithril Security Cooperative

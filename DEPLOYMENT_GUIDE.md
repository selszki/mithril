# MITHRIL Security Cooperative — Deployment Guide
# How to deploy any Mithril product to production

## Quick Start

All products support the same deployment interface:

```
./deploy.sh deploy          # Docker Compose (recommended for most)
./deploy.sh systemd         # systemd + virtualenv (Hetzner bare metal)
./deploy.sh status          # Check health + running services
./deploy.sh logs            # Tail logs
./deploy.sh restart         # Restart service
./deploy.sh stop            # Stop service
```

## Port Map

| Product       | Port  | Notes                                  |
|---------------|-------|----------------------------------------|
| RedFlag       | 8020  | Threat monitoring                      |
| Sentinel      | 8040  | SIEM                                   |
| GhostOut      | 8030  | Privacy erasure                        |
| ThreatScan    | 8765  | Pre-execution file scanner             |
| CipherGate    | 8070  | MPC crypto inheritance                |
| IronGate      | 8050  | Host IDS (needs CAP_NET_ADMIN)         |
| PasskeyVault  | 8010  | Password manager                      |
| CodeHunter    | 8766  | Bug bounty research                    |
| ForgeBench    | 8090  | AI code stress tester                  |

## Environment Setup

1. Copy `.env.example` → `.env`
2. Fill in API keys and secrets
3. Never commit `.env` to git

## Backup & Restore

All products share the same backup interface:

```
./backup.sh backup          # gzip + timestamp, auto-prune old backups
./backup.sh restore <file> # restore from backup file
./backup.sh verify          # integrity check
```

Default retention: 30 days (CipherGate: 90 days)

## systemd Deployment (Hetzner bare metal)

Requirements: Python 3.12+, pip, virtualenv, curl

```bash
./deploy.sh systemd
systemctl status <product>   # check status
journalctl -u <product> -f   # tail logs
```

systemd timers run health checks every 5 minutes and ClamAV
signature updates every 6 hours (ThreatScan).

## Docker Deployment (Coolify / VPS)

Requirements: Docker + Docker Compose

```bash
docker compose build
docker compose up -d
docker compose ps
```

## Security Hardening

All systemd units include:
- `NoNewPrivileges=true`
- `ProtectSystem=strict`
- `ProtectHome=true`
- `PrivateTmp=true`
- `ReadOnlyDirectories=/opt/<product>`
- Memory + file descriptor limits

## Firewall

```bash
# Allow only ports in use
ufw allow 8020/tcp   # RedFlag
ufw allow 8040/tcp   # Sentinel
ufw allow 8030/tcp   # GhostOut
ufw allow 8765/tcp   # ThreatScan
ufw allow 8070/tcp   # CipherGate
ufw allow 8050/tcp   # IronGate
ufw allow 8010/tcp   # PasskeyVault
ufw allow 8766/tcp   # CodeHunter
```

## Production Checklist

- [ ] All API keys configured in `.env`
- [ ] Backup cron job configured (`0 2 * * * /opt/<product>/backup.sh backup`)
- [ ] Logrotate configured (`/etc/logrotate.d/<product>`)
- [ ] Healthcheck timer enabled (`systemctl enable --now <product>-healthcheck.timer`)
- [ ] Firewall ports restricted to expected sources
- [ ] TLS termination (nginx/Caddy) in front of all services
- [ ] Root backup verified: `./backup.sh verify`

## Docker Healthcheck

All services expose `GET /health` returning `{"status": "ok"}`.
Docker healthcheck runs every 30s, times out at 10s, retries 3 times.

## Upgrading

```bash
# Docker
git pull && docker compose build && docker compose up -d

# systemd
git pull
pip install -e /opt/<product>
systemctl restart <product>
```
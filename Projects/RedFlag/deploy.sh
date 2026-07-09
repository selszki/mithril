#!/bin/bash
# RedFlag Deployment — Coolify / systemd / Docker
# MITHRIL Security Cooperative

set -e

# ── Colors ──────────────────────────────────────────────────────────────────
RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'

log() { echo -e "${GREEN}[deploy]${NC} $1"; }
warn() { echo -e "${YELLOW}[warn]${NC} $1"; }
die() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

# ── Env validation ─────────────────────────────────────────────────────────
check_env() {
    log "Validating environment..."
    [[ -n "$HIBP_API_KEY" ]] || warn "HIBP_API_KEY not set — breach checks will be limited"
    [[ -n "$TELEGRAM_BOT_TOKEN" ]] || warn "TELEGRAM_BOT_TOKEN not set — alerts disabled"

    # Ensure data dir exists
    mkdir -p /data /logs
    chmod 750 /data /logs
}

# ── Pre-deploy health check ───────────────────────────────────────────────
health_check() {
    log "Running pre-deploy health check..."
    if curl -sf http://localhost:8020/health > /dev/null 2>&1; then
        warn "RedFlag already running on port 8020 — stop it first with: docker compose down"
        exit 1
    fi
    log "Port 8020 is free — ready to deploy"
}

# ── Docker Compose Deploy ─────────────────────────────────────────────────
deploy_docker() {
    log "Deploying RedFlag via Docker Compose..."
    docker compose down --remove-orphans 2>/dev/null || true
    docker compose build --no-cache
    docker compose up -d

    # Wait for healthy
    log "Waiting for service to become healthy..."
    for i in $(seq 1 30); do
        if curl -sf http://localhost:8020/health > /dev/null 2>&1; then
            log "RedFlag is live at http://localhost:8020"
            docker compose ps
            return 0
        fi
        sleep 2
    done
    die "Service failed to become healthy within 60s"
}

# ── systemd Deploy ────────────────────────────────────────────────────────
deploy_systemd() {
    log "Installing RedFlag as systemd service..."

    [[ -f /etc/systemd/system/redflag.service ]] && \
        warn "redflag.service already exists — will overwrite"

    cat > /etc/systemd/system/redflag.service << 'EOF'
[Unit]
Description=RedFlag — Real-time Threat Monitor
After=network.target redis.service
Requires=redis.service

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=/opt/redflag
ExecStart=/opt/redflag/venv/bin/python -m uvicorn api.main:app --host 0.0.0.0 --port 8020 --workers 2
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1
EnvironmentFile=/opt/redflag/.env

# Security hardening
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyDirectories=/opt/redflag
WritableDirectories=/data /logs

# Resource limits
LimitNOFILE=65536
MemoryMax=512M

# Logging
StandardOutput=journal
StandardError=journal
SyslogIdentifier=redflag

[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/redflag-healthcheck.service << 'EOF'
[Unit]
Description=RedFlag Healthcheck
After=redflag.service
Requires=redflag.service

[Service]
Type=oneshot
ExecStart=/bin/bash -c 'curl -sf http://localhost:8020/health || exit 1'
EOF

    cat > /etc/systemd/system/redflag-healthcheck.timer << 'EOF'
[Unit]
Description=RedFlag Healthcheck every 5 min
After=redflag.service

[Timer]
OnBootSec=30
OnUnitActiveSec=5min
Unit=redflag-healthcheck.service

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable --now redflag-healthcheck.timer
    systemctl restart redflag

    log "systemd service installed. Status: systemctl status redflag"
}

# ── Rollback ─────────────────────────────────────────────────────────────
rollback() {
    log "Rolling back RedFlag..."
    docker compose down
    docker volume ls -q | grep redflag && docker volume rm $(docker volume ls -q | grep redflag) 2>/dev/null || true
    log "Rollback complete"
}

# ── Logs ──────────────────────────────────────────────────────────────────
logs() {
    docker compose logs -f --tail=100
}

# ── Status ───────────────────────────────────────────────────────────────
status() {
    echo "=== RedFlag Status ==="
    curl -s http://localhost:8020/health 2>/dev/null && echo "" || echo "Service unreachable"
    docker compose ps 2>/dev/null || echo "Not running via Docker"
}

# ── CLI ───────────────────────────────────────────────────────────────────
case "${1:-deploy}" in
    deploy)        check_env; health_check; deploy_docker ;;
    systemd)       check_env; health_check; deploy_systemd ;;
    rollback)      rollback ;;
    logs)          logs ;;
    status)       status ;;
    restart)      docker compose restart; status ;;
    stop)          docker compose down; log "Stopped" ;;
    *)             echo "Usage: $0 {deploy|systemd|rollback|logs|status|restart|stop}" ;;
esac
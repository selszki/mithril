#!/bin/bash
# GhostOut Deployment — systemd / Docker
# MITHRIL Security Cooperative

set -e

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
log() { echo -e "${GREEN}[deploy]${NC} $*"; }
warn() { echo -e "${YELLOW}[warn]${NC} $1"; }
die() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

check_env() {
    mkdir -p /data /logs
    chmod 750 /data /logs
    [[ -n "$SMTP_HOST" ]] || warn "SMTP not configured — email removal requests disabled"
}

health_check() {
    if curl -sf http://localhost:8030/health > /dev/null 2>&1; then
        warn "GhostOut already running on port 8030"
        exit 1
    fi
    log "Port 8030 free"
}

deploy_docker() {
    log "Deploying GhostOut..."
    docker compose down --remove-orphans 2>/dev/null || true
    docker compose build
    docker compose up -d
    for i in $(seq 1 30); do
        if curl -sf http://localhost:8030/health > /dev/null 2>&1; then
            log "GhostOut live at http://localhost:8030"
            docker compose ps; return 0
        fi
        sleep 2
    done
    die "Service failed to become healthy"
}

deploy_systemd() {
    log "Installing GhostOut as systemd service..."
    cat > /etc/systemd/system/ghostout.service << 'EOF'
[Unit]
Description=GhostOut — Privacy Erasure Tool
After=network.target redis.service
Requires=redis.service

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=/opt/ghostout
ExecStart=/opt/ghostout/venv/bin/python -m uvicorn api.main:app --host 0.0.0.0 --port 8030 --workers 2
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1
EnvironmentFile=/opt/ghostout/.env
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyDirectories=/opt/ghostout
WritableDirectories=/data /logs
LimitNOFILE=65536
MemoryMax=1G
StandardOutput=journal
StandardError=journal
SyslogIdentifier=ghostout

[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/ghostout-healthcheck.timer << 'EOF'
[Unit]
Description=GhostOut Healthcheck every 5min
After=ghostout.service
Requires=ghostout.service

[Service]
Type=oneshot
ExecStart=/bin/bash -c 'curl -sf http://localhost:8030/health || exit 1'

[Timer]
OnBootSec=30
OnUnitActiveSec=5min
Unit=ghostout-healthcheck.service

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable --now ghostout-healthcheck.timer
    systemctl restart ghostout
    log "systemd installed"
}

case "${1:-deploy}" in
    deploy)   check_env; health_check; deploy_docker ;;
    systemd)  check_env; health_check; deploy_systemd ;;
    logs)     docker compose logs -f --tail=100 ;;
    status)  curl -s http://localhost:8030/health 2>/dev/null || echo "Unreachable"; docker compose ps 2>/dev/null ;;
    restart)  docker compose restart; status ;;
    stop)     docker compose down; log "Stopped" ;;
    *)        echo "Usage: $0 {deploy|systemd|logs|status|restart|stop}" ;;
esac
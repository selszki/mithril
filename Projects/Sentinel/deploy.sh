#!/bin/bash
# Sentinel Deployment — Coolify / systemd / Docker
# MITHRIL Security Cooperative

set -e

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
log() { echo -e "${GREEN}[deploy]${NC} $*"; }
warn() { echo -e "${YELLOW}[warn]${NC} $1"; }
die() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

check_env() {
    mkdir -p /data/sentinel /logs
    chmod 750 /data/sentinel /logs
}

health_check() {
    if curl -sf http://localhost:8040/health > /dev/null 2>&1; then
        warn "Sentinel already running on port 8040"
        exit 1
    fi
    log "Port 8040 free"
}

deploy_docker() {
    log "Deploying Sentinel via Docker Compose..."
    docker compose down --remove-orphans 2>/dev/null || true
    docker compose build --no-cache
    docker compose up -d
    for i in $(seq 1 30); do
        if curl -sf http://localhost:8040/health > /dev/null 2>&1; then
            log "Sentinel live at http://localhost:8040"
            docker compose ps
            return 0
        fi
        sleep 2
    done
    die "Service failed to become healthy"
}

deploy_systemd() {
    log "Installing Sentinel as systemd service..."
    mkdir -p /opt/sentinel

    cat > /etc/systemd/system/sentinel.service << 'EOF'
[Unit]
Description=Sentinel — Privacy-First SIEM
After=network.target redis.service
Requires=redis.service

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=/opt/sentinel
ExecStart=/opt/sentinel/venv/bin/python -m uvicorn api.main:app --host 0.0.0.0 --port 8040 --workers 2
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1
EnvironmentFile=/opt/sentinel/.env
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyDirectories=/opt/sentinel
WritableDirectories=/data/sentinel /logs
LimitNOFILE=65536
MemoryMax=1G
StandardOutput=journal
StandardError=journal
SyslogIdentifier=sentinel

[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/sentinel-healthcheck.timer << 'EOF'
[Unit]
Description=Sentinel Healthcheck every 5 min
After=sentinel.service
Requires=sentinel.service

[Service]
Type=oneshot
ExecStart=/bin/bash -c 'curl -sf http://localhost:8040/health || exit 1'

[Timer]
OnBootSec=30
OnUnitActiveSec=5min
Unit=sentinel-healthcheck.service

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable --now sentinel-healthcheck.timer
    systemctl restart sentinel
    log "systemd installed"
}

logs() { docker compose logs -f --tail=100; }
status() {
    echo "=== Sentinel Status ==="
    curl -s http://localhost:8040/health 2>/dev/null && echo "" || echo "Unreachable"
    docker compose ps 2>/dev/null || echo "Not running via Docker"
}

case "${1:-deploy}" in
    deploy)    check_env; health_check; deploy_docker ;;
    systemd)   check_env; health_check; deploy_systemd ;;
    logs)      logs ;;
    status)   status ;;
    restart)   docker compose restart; status ;;
    stop)      docker compose down; log "Stopped" ;;
    *)         echo "Usage: $0 {deploy|systemd|logs|status|restart|stop}" ;;
esac
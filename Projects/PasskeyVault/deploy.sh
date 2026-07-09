#!/bin/bash
# PasskeyVault Deployment — systemd / Docker
# MITHRIL Security Cooperative

set -e

GREEN='\033[0;32m'; RED='\033[0;31m'; NC='\033[0m'
log() { echo -e "${GREEN}[deploy]${NC} $*"; }
die() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

mkdir -p /data /logs

health_check() {
    if curl -sf http://localhost:8010/health > /dev/null 2>&1; then
        echo "[warn] PasskeyVault already running on port 8010"
        exit 1
    fi
}

deploy_docker() {
    log "Deploying PasskeyVault..."
    docker compose down --remove-orphans 2>/dev/null || true
    docker compose build
    docker compose up -d
    for i in $(seq 1 30); do
        if curl -sf http://localhost:8010/health > /dev/null 2>&1; then
            log "PasskeyVault live at http://localhost:8010"
            docker compose ps; return 0
        fi
        sleep 2
    done
    die "Service failed to become healthy"
}

deploy_systemd() {
    log "Installing PasskeyVault as systemd service..."
    cat > /etc/systemd/system/passkeyvault.service << 'EOF'
[Unit]
Description=PasskeyVault — Zero-Knowledge Password Manager
After=network.target mysql.service
Requires=mysql.service

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=/opt/passkeyvault
ExecStart=/opt/passkeyvault/venv/bin/python -m uvicorn api.main:app --host 0.0.0.0 --port 8010 --workers 2
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1
EnvironmentFile=/opt/passkeyvault/.env
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyDirectories=/opt/passkeyvault
WritableDirectories=/data /logs
LimitNOFILE=65536
MemoryMax=1G
StandardOutput=journal
StandardError=journal
SyslogIdentifier=passkeyvault

[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/passkeyvault-healthcheck.timer << 'EOF'
[Unit]
Description=PasskeyVault Healthcheck every 5min
After=passkeyvault.service
Requires=passkeyvault.service

[Service]
Type=oneshot
ExecStart=/bin/bash -c 'curl -sf http://localhost:8010/health || exit 1'

[Timer]
OnBootSec=30
OnUnitActiveSec=5min
Unit=passkeyvault-healthcheck.service

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable --now passkeyvault-healthcheck.timer
    systemctl restart passkeyvault
    log "systemd installed"
}

case "${1:-deploy}" in
    deploy)   health_check; deploy_docker ;;
    systemd)  health_check; deploy_systemd ;;
    logs)     docker compose logs -f --tail=100 ;;
    status)   curl -s http://localhost:8010/health || echo "Unreachable"; docker compose ps 2>/dev/null ;;
    restart)  docker compose restart; status ;;
    stop)     docker compose down; log "Stopped" ;;
    *)        echo "Usage: $0 {deploy|systemd|logs|status|restart|stop}" ;;
esac
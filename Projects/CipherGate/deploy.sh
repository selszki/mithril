#!/bin/bash
# CipherGate Deployment — systemd / Docker
# MITHRIL Security Cooperative

set -e

GREEN='\033[0;32m'; RED='\033[0;31m'; NC='\033[0m'
log() { echo -e "${GREEN}[deploy]${NC} $*"; }
die() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

mkdir -p /data/ciphergate /logs

health_check() {
    if curl -sf http://localhost:8070/health > /dev/null 2>&1; then
        echo "[warn] CipherGate already running on port 8070"
        exit 1
    fi
}

deploy_docker() {
    log "Deploying CipherGate..."
    docker compose down --remove-orphans 2>/dev/null || true
    docker compose build
    docker compose up -d
    for i in $(seq 1 30); do
        if curl -sf http://localhost:8070/health > /dev/null 2>&1; then
            log "CipherGate live at http://localhost:8070"
            docker compose ps; return 0
        fi
        sleep 2
    done
    die "Service failed to become healthy"
}

deploy_systemd() {
    log "Installing CipherGate as systemd service..."
    cat > /etc/systemd/system/ciphergate.service << 'EOF'
[Unit]
Description=CipherGate — MPC Crypto Inheritance
After=network.target

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=/opt/ciphergate
ExecStart=/opt/ciphergate/venv/bin/python -m uvicorn api.main:app --host 0.0.0.0 --port 8070 --workers 2
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1
EnvironmentFile=/opt/ciphergate/.env
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyDirectories=/opt/ciphergate
WritableDirectories=/data/ciphergate /logs
LimitNOFILE=65536
MemoryMax=512M
StandardOutput=journal
StandardError=journal
SyslogIdentifier=ciphergate

[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/ciphergate-healthcheck.timer << 'EOF'
[Unit]
Description=CipherGate Healthcheck every 5min
After=ciphergate.service
Requires=ciphergate.service

[Service]
Type=oneshot
ExecStart=/bin/bash -c 'curl -sf http://localhost:8070/health || exit 1'

[Timer]
OnBootSec=30
OnUnitActiveSec=5min
Unit=ciphergate-healthcheck.service

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable --now ciphergate-healthcheck.timer
    systemctl restart ciphergate
    log "systemd installed"
}

case "${1:-deploy}" in
    deploy)   health_check; deploy_docker ;;
    systemd)  health_check; deploy_systemd ;;
    logs)     docker compose logs -f --tail=100 ;;
    status)   curl -s http://localhost:8070/health || echo "Unreachable"; docker compose ps 2>/dev/null ;;
    restart)  docker compose restart; status ;;
    stop)     docker compose down; log "Stopped" ;;
    *)        echo "Usage: $0 {deploy|systemd|logs|status|restart|stop}" ;;
esac
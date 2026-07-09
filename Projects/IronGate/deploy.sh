#!/bin/bash
# IronGate Deployment — systemd / Docker
# MITHRIL Security Cooperative

set -e

GREEN='\033[0;32m'; RED='\033[0;31m'; NC='\033[0m'
log() { echo -e "${GREEN}[deploy]${NC} $*"; }
die() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

mkdir -p /data/irongate /logs

health_check() {
    if curl -sf http://localhost:8050/health > /dev/null 2>&1; then
        echo "[warn] IronGate already running on port 8050"
        exit 1
    fi
}

deploy_docker() {
    log "Deploying IronGate..."
    docker compose down --remove-orphans 2>/dev/null || true
    docker compose build
    docker compose up -d
    for i in $(seq 1 30); do
        if curl -sf http://localhost:8050/health > /dev/null 2>&1; then
            log "IronGate live at http://localhost:8050"
            docker compose ps; return 0
        fi
        sleep 2
    done
    die "Service failed to become healthy"
}

deploy_systemd() {
    log "Installing IronGate as systemd service..."
    # eBPF requires CAP_NET_ADMIN — use a privileged service
    cat > /etc/systemd/system/irongate.service << 'EOF'
[Unit]
Description=IronGate — Host-based IDS
After=network.target

[Service]
Type=simple
User=root                          # eBPF needs root
Group=root
WorkingDirectory=/opt/irongate
ExecStart=/opt/irongate/venv/bin/python -m uvicorn api.main:app --host 0.0.0.0 --port 8050 --workers 1
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1
EnvironmentFile=/opt/irongate/.env
# Note: eBPF probe requires CAP_NET_ADMIN capability
# Add to systemd: AmbientCapabilities=CAP_NET_ADMIN
AmbientCapabilities=CAP_NET_ADMIN CAP_NET_RAW
MemoryMax=1G
StandardOutput=journal
StandardError=journal
SyslogIdentifier=irongate

[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/irongate-healthcheck.timer << 'EOF'
[Unit]
Description=IronGate Healthcheck every 5min
After=irongate.service
Requires=irongate.service

[Service]
Type=oneshot
ExecStart=/bin/bash -c 'curl -sf http://localhost:8050/health || exit 1'

[Timer]
OnBootSec=30
OnUnitActiveSec=5min
Unit=irongate-healthcheck.service

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable --now irongate-healthcheck.timer
    systemctl restart irongate
    log "systemd installed"
}

case "${1:-deploy}" in
    deploy)   health_check; deploy_docker ;;
    systemd)  health_check; deploy_systemd ;;
    logs)     docker compose logs -f --tail=100 ;;
    status)   curl -s http://localhost:8050/health || echo "Unreachable"; docker compose ps 2>/dev/null ;;
    restart)  docker compose restart; status ;;
    stop)     docker compose down; log "Stopped" ;;
    *)        echo "Usage: $0 {deploy|systemd|logs|status|restart|stop}" ;;
esac
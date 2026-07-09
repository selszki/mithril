#!/bin/bash
# ThreatScan Deployment — systemd / Docker
# MITHRIL Security Cooperative

set -e

GREEN='\033[0;32m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
log() { echo -e "${GREEN}[deploy]${NC} $*"; }
die() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

mkdir -p /data/threatscan /logs

health_check() {
    if curl -sf http://localhost:8765/health > /dev/null 2>&1; then
        echo "[warn] ThreatScan already running on port 8765"
        exit 1
    fi
}

deploy_docker() {
    log "Deploying ThreatScan..."
    docker compose down --remove-orphans 2>/dev/null || true
    docker compose build
    docker compose up -d
    for i in $(seq 1 30); do
        if curl -sf http://localhost:8765/health > /dev/null 2>&1; then
            log "ThreatScan live at http://localhost:8765"
            docker compose ps; return 0
        fi
        sleep 2
    done
    die "Service failed to become healthy"
}

deploy_systemd() {
    log "Installing ThreatScan as systemd service..."
    cat > /etc/systemd/system/threatscan.service << 'EOF'
[Unit]
Description=ThreatScan — 5-Layer Pre-Execution File Scanner
After=network.target

[Service]
Type=simple
User=www-data
Group=www-data
WorkingDirectory=/opt/threatscan
ExecStart=/opt/threatscan/venv/bin/python -m uvicorn api.main:app --host 0.0.0.0 --port 8765 --workers 2
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1
EnvironmentFile=/opt/threatscan/.env
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
PrivateTmp=true
ReadOnlyDirectories=/opt/threatscan
WritableDirectories=/data/threatscan /logs /tmp
LimitNOFILE=65536
MemoryMax=2G
StandardOutput=journal
StandardError=journal
SyslogIdentifier=threatscan

[Install]
WantedBy=multi-user.target
EOF

    cat > /etc/systemd/system/threatscan-freshclam.timer << 'EOF'
[Unit]
Description=ThreatScan ClamAV database update every 6h
After=threatscan.service

[Service]
Type=oneshot
ExecStart=/usr/bin/freshclam --quiet

[Timer]
OnBootSec=5
OnUnitActiveSec=6h
Unit=threatscan-freshclam.service

[Install]
WantedBy=timers.target
EOF

    systemctl daemon-reload
    systemctl enable --now threatscan-freshclam.timer
    systemctl restart threatscan
    log "systemd installed"
}

case "${1:-deploy}" in
    deploy)   health_check; deploy_docker ;;
    systemd)  health_check; deploy_systemd ;;
    logs)     docker compose logs -f --tail=100 ;;
    status)   curl -s http://localhost:8765/health || echo "Unreachable"; docker compose ps 2>/dev/null ;;
    restart)  docker compose restart; status ;;
    stop)     docker compose down; log "Stopped" ;;
    *)        echo "Usage: $0 {deploy|systemd|logs|status|restart|stop}" ;;
esac
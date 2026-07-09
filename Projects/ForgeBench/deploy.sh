#!/bin/bash
# ForgeBench Deployment — CLI tool deployment
# MITHRIL Security Cooperative

set -e

GREEN='\033[0;32m'; RED='\033[0;31m'; NC='\033[0m'
log() { echo -e "${GREEN}[deploy]${NC} $*"; }
die() { echo -e "${RED}[ERROR]${NC} $1"; exit 1; }

# ── Install as CLI tool ────────────────────────────────────────────────────
install_cli() {
    log "Installing ForgeBench as system CLI..."
    pip install -e .
    log "Installed: forge-scan --help"
    log "Run: forge-scan ./src --format=summary --threshold=HIGH"
}

# ── Docker deploy ─────────────────────────────────────────────────────────
deploy_docker() {
    log "Deploying ForgeBench (API server on port 8090)..."
    docker build -t mithril/forgebench:latest .
    docker run -d --name forgebench -p 8090:8090 \
        -v "$(pwd):/scan" \
        --restart unless-stopped \
        mithril/forgebench:latest

    for i in $(seq 1 15); do
        if curl -sf http://localhost:8090/health > /dev/null 2>&1; then
            log "ForgeBench API live at http://localhost:8090"
            return 0
        fi
        sleep 2
    done
    die "Service failed to start"
}

# ── CI/CD Integration ────────────────────────────────────────────────────
ci_scan() {
    TARGET="${1:-.}"
    THRESHOLD="${2:-HIGH}"
    log "Scanning $TARGET (threshold: $THRESHOLD)..."
    PYTHONPATH=src python3 -m scanner.forge_scanner "$TARGET" \
        --format=json \
        --threshold="$THRESHOLD" \
        --output="/tmp/forge-report.json"

    # Exit non-zero if CRITICAL/HIGH findings exist
    CRIT=$(python3 -c "import json; d=json.load(open('/tmp/forge-report.json')); print(sum(1 for f in d['findings'] if f['severity'] in ('CRITICAL','HIGH')))")
    if [[ "$CRIT" -gt 0 ]]; then
        echo "[FORGEBENCH] FAILED — $CRIT critical/high issues found"
        echo "[FORGEBENCH] Report: /tmp/forge-report.json"
        exit 1
    fi
    log "Passed — 0 critical/high issues"
}

case "${1:-install}" in
    install)    install_cli ;;
    docker)    deploy_docker ;;
    ci-scan)   ci_scan "${2:-.}" "${3:-HIGH}" ;;
    help)      echo "Usage: $0 {install|docker|ci-scan <path> <threshold>}" ;;
    *)         echo "Usage: $0 {install|docker|ci-scan <path> <threshold>}" ;;
esac
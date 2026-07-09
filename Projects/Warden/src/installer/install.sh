#!/bin/bash
# WARDEN Installation Script
# Run as: sudo ./install.sh

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
INSTALL_BASE="/opt/warden"
WARDEN_USER="warden"
WARDEN_GROUP="warden"

log() { echo "[WARDEN Install] $*"; }
err() { echo "[WARDEN Install] ERROR: $*" >&2; exit 1; }

# ─── Check running as root ───────────────────────────────────
if [[ $EUID -ne 0 ]]; then
    err "Must be run as root (sudo)"
fi

# ─── Detect distribution ─────────────────────────────────────
if [[ -f /etc/os-release ]]; then
    . /etc/os-release
    DISTRO="$ID"
else
    DISTRO="unknown"
fi
log "Detected distribution: $DISTRO"

# ─── Check BCC ───────────────────────────────────────────────
log "Checking for BCC (BPF Compiler Collection)..."
if command -v bcc-tool &>/dev/null || command -v bcc &>/dev/null; then
    log "BCC appears to be installed"
elif command -v python3 &>/dev/null; then
    # Try Python BCC import
    if python3 -c "from bcc import BPF; print('ok')" 2>/dev/null; then
        log "BCC Python bindings found"
    else
        log "WARNING: BCC not found — will run in simulation mode"
        log "To install BCC on Debian/Ubuntu:"
        log "  sudo apt-get install bpfcc-tools python3-bpfcc"
        log "To install BCC on RHEL/Fedora:"
        log "  sudo dnf install bcc-tools python3-bcc"
    fi
else
    log "WARNING: Python3 not found"
fi

# ─── Check kernel version ─────────────────────────────────────
KVER=$(uname -r)
log "Kernel version: $KVER"
if [[ ! "$KVER" =~ ^5\.[0-9]+ ]] && [[ ! "$KVER" =~ ^4\.[0-9]+ ]]; then
    log "WARNING: Kernel < 5.0 may have limited eBPF support"
fi

# ─── Check BPF filesystem ──────────────────────────────────────
if [[ -d /sys/kernel/debug/tracing ]] || [[ -d /sys/kernel/bpf ]]; then
    log "BPF filesystem available"
else
    log "WARNING: BPF debugfs not mounted at /sys/kernel/debug"
fi

# ─── Create warden user ───────────────────────────────────────
log "Creating warden user/group..."
if ! getent group "$WARDEN_GROUP" &>/dev/null; then
    groupadd -r "$WARDEN_GROUP" || log "WARNING: Could not create group (may already exist)"
fi
if ! getent passwd "$WARDEN_USER" &>/dev/null; then
    useradd -r -g "$WARDEN_GROUP" -d /var/lib/warden \
        -s /usr/sbin/nologin -c "WARDEN Agent" "$WARDEN_USER" \
        || log "WARNING: Could not create user (may already exist)"
fi
mkdir -p /var/lib/warden /var/log/warden /etc/warden
chown -R "$WARDEN_USER:$WARDEN_GROUP" /var/lib/warden /var/log/warden

# ─── Install WARDEN files ─────────────────────────────────────
log "Installing WARDEN to $INSTALL_BASE..."
mkdir -p "$INSTALL_BASE"
cp -r "$SCRIPT_DIR/src" "$INSTALL_BASE/"
cp -r "$SCRIPT_DIR/docs" "$INSTALL_BASE/"

# Create rules directory with default rules
mkdir -p "$INSTALL_BASE/rules"
for sig in "$SCRIPT_DIR/src/rules/signatures/"*.yaml; do
    if [[ -f "$sig" ]]; then
        cp "$sig" "$INSTALL_BASE/rules/"
    fi
done

# ─── Install default config ───────────────────────────────────
if [[ ! -f /etc/warden/config.yaml ]]; then
    log "Installing default config to /etc/warden/config.yaml..."
    mkdir -p /etc/warden
    cat > /etc/warden/config.yaml << 'EOF'
warden:
  hostname: ""
  event_buffer_size: 10000
  event_retention: 5000
  log_level: "INFO"

ebpf:
  userspace_held_duration: 60

rules:
  rules_dir: "/opt/warden/rules"
  reload_interval: 300

alert:
  telegram:
    enabled: false
    bot_token: ""
    chat_id: ""
  webhook:
    enabled: false
    url: ""
    timeout: 10
  syslog:
    enabled: true
    host: "localhost"
    port: 514
    protocol: "UDP"
    facility: "LOCAL0"

api:
  host: "0.0.0.0"
  port: 9000
EOF
    chmod 640 /etc/warden/config.yaml
fi

chown -R root:root "$INSTALL_BASE"
chmod 755 "$INSTALL_BASE"

# ─── Install systemd unit ─────────────────────────────────────
log "Installing systemd service..."
UNIT="/etc/systemd/system/warden.service"
cat > "$UNIT" << 'EOF'
[Unit]
Description=WARDEN — Endpoint Activity Response & Detection Engine
After=network.target
Wants=network.target

[Service]
Type=simple
User=warden
Group=warden
ExecStart=/usr/bin/python3 -m src.main --config /etc/warden/config.yaml
Restart=on-failure
RestartSec=10s
TimeoutStartSec=30s
TimeoutStopSec=30s
Environment=PYTHONUNBUFFERED=1
LogLevel=info
StandardOutput=journal
StandardError=journal

# Required capabilities for eBPF
AmbientCapabilities=CAP_SYS_ADMIN CAP_NET_ADMIN CAP_SYS_RESOURCE CAP_AUDIT_READ

# Security hardening
NoNewPrivileges=false
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/warden /var/log/warden /etc/warden
PrivateTmp=true
LockPersonality=true
MemoryDenyWriteExecute=true
RestrictRealtime=true

[Install]
WantedBy=multi-user.target
EOF

chmod 644 "$UNIT"
systemctl daemon-reload

# ─── Install Python dependencies ───────────────────────────────
log "Installing Python dependencies..."
PYTHON_DEPS="pyyaml pydantic fastapi uvicorn aiohttp"
if python3 -c "from bcc import BPF" 2>/dev/null; then
    PYTHON_DEPS="$PYTHON_DEPS bpfcc"
fi

if command -v pip3 &>/dev/null; then
    pip3 install --quiet $PYTHON_DEPS 2>/dev/null || \
        log "WARNING: Some Python packages may have failed to install"
elif command -v pip &>/dev/null; then
    pip install --quiet $PYTHON_DEPS 2>/dev/null || \
        log "WARNING: Some Python packages may have failed to install"
else
    log "WARNING: pip not found — Python packages not installed"
fi

# ─── Summary ─────────────────────────────────────────────────
log ""
log "========================================"
log "  WARDEN Installation Complete"
log "========================================"
log ""
log "Next steps:"
log "  1. Edit /etc/warden/config.yaml to configure alerting"
log "  2. Enable and start the service:"
log "       sudo systemctl enable --now warden"
log "  3. Check status:"
log "       sudo systemctl status warden"
log "  4. View logs:"
log "       journalctl -u warden -f"
log "  5. Access API:"
log "       curl http://localhost:9000/health"
log ""
log "To enable Telegram alerts, set telegram.bot_token and telegram.chat_id"
log "in /etc/warden/config.yaml."
log ""

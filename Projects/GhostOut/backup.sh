#!/bin/bash
# GhostOut Backup & Restore

set -e
SRC_DB="${GHOSTOUT_DB:-/data/ghostout.db}"
DEST_DIR="${BACKUP_DIR:-/backups/ghostout}"
DEST="${DEST_DIR}/ghostout-$(date +%Y%m%d-%H%M%S).db.gz"
RETENTION_DAYS="${RETENTION_DAYS:-30}"

log() { echo "[$(date +%Y-%m-%d\ %H:%M)] $*"; }

backup() {
    mkdir -p "$DEST_DIR"
    log "Backing up: $SRC_DB → $DEST"
    [[ -f "$SRC_DB" ]] || { echo "DB not found at $SRC_DB"; exit 1; }
    gzip -9 < "$SRC_DB" > "$DEST"
    chmod 600 "$DEST"
    log "Done: $(du -h "$DEST" | cut -f1)"
    find "$DEST_DIR" -name "ghostout-*.db.gz" -mtime "+$RETENTION_DAYS" -delete
}

restore() {
    BACKUP="$1"
    [[ -f "$BACKUP" ]] || { echo "Not found: $BACKUP"; exit 1; }
    log "Restoring from $BACKUP"
    gunzip -c "$BACKUP" > "$SRC_DB"
    docker compose restart ghostout
    log "Restored"
}

case "${1:-backup}" in
    backup)  backup ;;
    restore) restore "$2" ;;
esac
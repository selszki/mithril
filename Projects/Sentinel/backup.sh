#!/bin/bash
# Sentinel Backup & Restore

set -e
SRC_DB="${SENTINEL_DB:-/data/sentinel.db}"
DEST_DIR="${BACKUP_DIR:-/backups/sentinel}"
DEST="${DEST_DIR}/sentinel-$(date +%Y%m%d-%H%M%S).db.gz"
RETENTION_DAYS="${RETENTION_DAYS:-30}"

log() { echo "[$(date +%Y-%m-%d\ %H:%M)] $*"; }

backup() {
    mkdir -p "$DEST_DIR"
    log "Backing up: $SRC_DB → $DEST"
    gzip -9 < "$SRC_DB" > "$DEST"
    chmod 600 "$DEST"
    log "Done: $(du -h "$DEST" | cut -f1)"
    find "$DEST_DIR" -name "sentinel-*.db.gz" -mtime "+$RETENTION_DAYS" -delete
}

restore() {
    BACKUP="$1"
    [[ -f "$BACKUP" ]] || { echo "Not found: $BACKUP"; exit 1; }
    log "Restoring from $BACKUP"
    docker compose exec -T sentinel python -c "
import sqlite3, gzip, shutil
with gzip.open('$BACKUP','rb') as f:
    with open('$SRC_DB','wb') as out:
        shutil.copyfileobj(f, out)
" 2>/dev/null || gunzip -c "$BACKUP" > "$SRC_DB"
    docker compose restart sentinel
    log "Restored"
}

verify() {
    docker compose exec -T sentinel python -c "
import sqlite3, os
conn = sqlite3.connect(os.environ.get('SENTINEL_DB','/data/sentinel.db'))
conn.execute('PRAGMA integrity_check').fetchone()
conn.execute('SELECT COUNT(*) FROM events').fetchone()
print('DB OK')
"
}

case "${1:-backup}" in
    backup)  backup ;;
    restore) restore "$2" ;;
    verify)  verify ;;
esac
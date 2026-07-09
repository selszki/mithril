#!/bin/bash
# RedFlag Backup & Restore
# MITHRIL Security Cooperative

set -e
SRC_DB="${REDFLAG_DB:-/data/redflag.db}"
DEST_DIR="${BACKUP_DIR:-/backups/redflag}"
DEST="${DEST_DIR}/redflag-$(date +%Y%m%d-%H%M%S).db.gz"
RETENTION_DAYS="${RETENTION_DAYS:-30}"

log() { echo "[$(date +%Y-%m-%d\ %H:%M)] $*"; }

[[ -f "$SRC_DB" ]] || { echo "DB not found at $SRC_DB"; exit 1; }
mkdir -p "$DEST_DIR"

# ── Backup ───────────────────────────────────────────────────────────────
backup() {
    log "Backing up RedFlag DB: $SRC_DB → $DEST"
    gzip -9 < "$SRC_DB" > "$DEST"
    chmod 600 "$DEST"
    log "Backup complete: $DEST ($(du -h "$DEST" | cut -f1))"

    # Prune old backups
    find "$DEST_DIR" -name "redflag-*.db.gz" -mtime "+$RETENTION_DAYS" -delete
    log "Pruned backups older than $RETENTION_DAYS days"
}

# ── Restore ───────────────────────────────────────────────────────────────
restore() {
    BACKUP="$1"
    [[ -f "$BACKUP" ]] || { echo "Backup not found: $BACKUP"; exit 1; }
    log "Restoring RedFlag from: $BACKUP"
    docker compose exec -T redflag python -c "
import sqlite3, gzip, shutil
with gzip.open('$BACKUP','rb') as f:
    with open('$SRC_DB','wb') as out:
        shutil.copyfileobj(f, out)
" 2>/dev/null || gunzip -c "$BACKUP" > "$SRC_DB"
    log "Restored. Restarting service..."
    docker compose restart redflag
}

# ── Verify ───────────────────────────────────────────────────────────────
verify() {
    log "Verifying database integrity..."
    docker compose exec -T redflag python -c "
import sqlite3, os
db = os.environ.get('REDFLAG_DB', '/data/redflag.db')
conn = sqlite3.connect(db)
conn.execute('PRAGMA integrity_check').fetchone()
conn.execute('SELECT COUNT(*) FROM monitored_entries').fetchone()
conn.execute('SELECT COUNT(*) FROM alerts').fetchone()
print('DB OK')
"
}

case "${1:-backup}" in
    backup)  backup ;;
    restore) restore "$2" ;;
    verify)  verify ;;
    *)      echo "Usage: $0 {backup|restore <file>|verify}" ;;
esac
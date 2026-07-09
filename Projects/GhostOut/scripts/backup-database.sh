#!/bin/bash

# Privacy Guardian Database Backup Script
# Run daily via cron for automated backups

set -euo pipefail

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
source "$PROJECT_ROOT/config/.env" 2>/dev/null || true

# Default values (override in config/.env)
MYSQL_HOST="${MYSQL_HOST:-localhost}"
MYSQL_PORT="${MYSQL_PORT:-3306}"
MYSQL_USER="${MYSQL_USER:-root}"
MYSQL_PASSWORD="${MYSQL_PASSWORD:-}"
MYSQL_DATABASE="${MYSQL_DATABASE:-privacy_guardian}"
BACKUP_DIR="${BACKUP_DIR:-$PROJECT_ROOT/backups}"
RETENTION_DAYS="${RETENTION_DAYS:-30}"
S3_BUCKET="${S3_BUCKET:-}"
S3_REGION="${S3_REGION:-us-east-1}"
ENCRYPT_BACKUPS="${ENCRYPT_BACKUPS:-false}"
GPG_RECIPIENT="${GPG_RECIPIENT:-}"

# Timestamp
TIMESTAMP=$(date +"%Y%m%d_%H%M%S")
BACKUP_FILE="privacy_guardian_${TIMESTAMP}.sql"
BACKUP_PATH="$BACKUP_DIR/$BACKUP_FILE"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Logging
log() {
    echo -e "${BLUE}[$(date '+%Y-%m-%d %H:%M:%S')]${NC} $1"
}

error() {
    echo -e "${RED}[ERROR]${NC} $1" >&2
}

success() {
    echo -e "${GREEN}[SUCCESS]${NC} $1"
}

warn() {
    echo -e "${YELLOW}[WARN]${NC} $1"
}

# Create backup directory
mkdir -p "$BACKUP_DIR"

# Check MySQL connection
log "Checking MySQL connection..."
if ! mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} -e "SELECT 1" "$MYSQL_DATABASE" &>/dev/null; then
    error "Failed to connect to MySQL database"
    exit 1
fi
success "MySQL connection verified"

# Create backup
log "Creating database backup: $BACKUP_FILE"

# Use mysqldump with optimal flags
mysqldump \
    -h "$MYSQL_HOST" \
    -P "$MYSQL_PORT" \
    -u "$MYSQL_USER" \
    ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    --single-transaction \
    --quick \
    --lock-tables=false \
    --routines \
    --triggers \
    --events \
    --hex-blob \
    "$MYSQL_DATABASE" > "$BACKUP_PATH"

if [ $? -ne 0 ]; then
    error "Backup failed"
    rm -f "$BACKUP_PATH"
    exit 1
fi

BACKUP_SIZE=$(du -h "$BACKUP_PATH" | cut -f1)
success "Backup created: $BACKUP_FILE ($BACKUP_SIZE)"

# Compress backup
log "Compressing backup..."
gzip "$BACKUP_PATH"
BACKUP_FILE="${BACKUP_FILE}.gz"
BACKUP_PATH="${BACKUP_PATH}.gz"
COMPRESSED_SIZE=$(du -h "$BACKUP_PATH" | cut -f1)
success "Backup compressed: $BACKUP_FILE ($COMPRESSED_SIZE)"

# Encrypt if enabled
if [ "$ENCRYPT_BACKUPS" = "true" ] && [ -n "$GPG_RECIPIENT" ]; then
    log "Encrypting backup..."
    gpg --encrypt --recipient "$GPG_RECIPIENT" --trust-model always \
        --output "${BACKUP_PATH}.gpg" "$BACKUP_PATH"
    rm "$BACKUP_PATH"
    BACKUP_FILE="${BACKUP_FILE}.gpg"
    BACKUP_PATH="${BACKUP_PATH}.gpg"
    success "Backup encrypted: $BACKUP_FILE"
fi

# Calculate checksum
log "Calculating checksum..."
cd "$BACKUP_DIR"
sha256sum "$BACKUP_FILE" > "${BACKUP_FILE}.sha256"
success "Checksum saved: ${BACKUP_FILE}.sha256"

# Upload to S3 if configured
if [ -n "$S3_BUCKET" ]; then
    log "Uploading to S3: s3://$S3_BUCKET/backups/"
    
    if ! command -v aws &> /dev/null; then
        error "AWS CLI not found. Install with: pip install awscli"
        exit 1
    fi
    
    aws s3 cp "$BACKUP_PATH" "s3://$S3_BUCKET/backups/$BACKUP_FILE" \
        --storage-class STANDARD_IA
    aws s3 cp "${BACKUP_PATH}.sha256" "s3://$S3_BUCKET/backups/${BACKUP_FILE}.sha256"
    
    success "Backup uploaded to S3"
    
    # Verify upload
    log "Verifying S3 upload..."
    aws s3 ls "s3://$S3_BUCKET/backups/$BACKUP_FILE" > /dev/null
    success "S3 upload verified"
fi

# Clean up old backups
log "Cleaning up backups older than $RETENTION_DAYS days..."
find "$BACKUP_DIR" -name "privacy_guardian_*.sql*" -type f -mtime +$RETENTION_DAYS -delete
find "$BACKUP_DIR" -name "privacy_guardian_*.sha256" -type f -mtime +$RETENTION_DAYS -delete

DELETED_COUNT=$(find "$BACKUP_DIR" -name "privacy_guardian_*.sql*" -type f -mtime +$RETENTION_DAYS | wc -l)
if [ "$DELETED_COUNT" -gt 0 ]; then
    success "Removed $DELETED_COUNT old backup files"
else
    log "No old backups to remove"
fi

# Clean up S3 old backups
if [ -n "$S3_BUCKET" ]; then
    log "Cleaning up S3 backups older than $RETENTION_DAYS days..."
    aws s3 ls "s3://$S3_BUCKET/backups/" --recursive | \
        awk -v date=$(date -d "$RETENTION_DAYS days ago" +%s) '
        {
            # Parse S3 date format: 2024-01-15 08:30:45 12345 file.sql.gz
            cmd = "date -d \"" $1 " " $2 "\" +%s"
            cmd | getline file_date
            close(cmd)
            if (file_date < date) print $4
        }' | \
        while read -r file; do
            aws s3 rm "s3://$S3_BUCKET/$file"
        done
fi

# Update backup log
echo "$(date '+%Y-%m-%d %H:%M:%S') | $BACKUP_FILE | $COMPRESSED_SIZE | $HOSTNAME" >> "$BACKUP_DIR/backup.log"

# Send notification if configured
if [ -n "$NOTIFY_EMAIL" ]; then
    log "Sending notification to $NOTIFY_EMAIL"
    
    cat <<EOF | mail -s "Privacy Guardian Backup Complete" "$NOTIFY_EMAIL"
Database backup completed successfully.

Backup: $BACKUP_FILE
Size: $COMPRESSED_SIZE
Location: $BACKUP_DIR
S3: ${S3_BUCKET:+s3://$S3_BUCKET/backups/$BACKUP_FILE}
Retention: $RETENTION_DAYS days

Timestamp: $(date)
Host: $HOSTNAME
EOF
fi

# Print summary
log "Backup Summary:"
echo "  File: $BACKUP_FILE"
echo "  Size: $COMPRESSED_SIZE"
echo "  Location: $BACKUP_DIR"
echo "  S3: ${S3_BUCKET:+s3://$S3_BUCKET/backups/}"
echo "  Retention: $RETENTION_DAYS days"
echo ""
success "Backup completed successfully!"

exit 0
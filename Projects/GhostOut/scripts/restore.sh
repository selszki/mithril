#!/bin/bash

# Privacy Guardian Database Restore Script
# Restore from backup with verification

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
source "$PROJECT_ROOT/config/.env" 2>/dev/null || true

MYSQL_HOST="${MYSQL_HOST:-localhost}"
MYSQL_PORT="${MYSQL_PORT:-3306}"
MYSQL_USER="${MYSQL_USER:-root}"
MYSQL_PASSWORD="${MYSQL_PASSWORD:-}"
MYSQL_DATABASE="${MYSQL_DATABASE:-privacy_guardian}"
BACKUP_DIR="${BACKUP_DIR:-$PROJECT_ROOT/backups}"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m'

log() { echo -e "${BLUE}[$(date '+%Y-%m-%d %H:%M:%S')]${NC} $1"; }
error() { echo -e "${RED}[ERROR]${NC} $1" >&2; }
success() { echo -e "${GREEN}[SUCCESS]${NC} $1"; }
warn() { echo -e "${YELLOW}[WARN]${NC} $1"; }

# Show usage
usage() {
    cat <<EOF
Usage: $0 [OPTIONS] <backup_file>

Restore Privacy Guardian database from backup.

Options:
    -l, --list          List available backups
    -f, --force         Skip confirmation
    -t, --test          Test restore without applying
    -h, --help          Show this help

Examples:
    $0 --list
    $0 privacy_guardian_20240115_120000.sql.gz
    $0 --test privacy_guardian_20240115_120000.sql.gz
    $0 --force s3://mybucket/backups/privacy_guardian_20240115_120000.sql.gz

EOF
    exit 0
}

# List available backups
list_backups() {
    log "Available backups in $BACKUP_DIR:"
    
    if [ ! -d "$BACKUP_DIR" ]; then
        error "Backup directory not found: $BACKUP_DIR"
        exit 1
    fi
    
    ls -lah "$BACKUP_DIR"/*.sql* 2>/dev/null | awk '{print $9, $5, $6, $7, $8}' | column -t || {
        warn "No backups found locally"
    }
    
    # Check S3 if configured
    if [ -n "${S3_BUCKET:-}" ] && command -v aws &> /dev/null; then
        echo ""
        log "Backups in S3 (s3://$S3_BUCKET/backups/):"
        aws s3 ls "s3://$S3_BUCKET/backups/" | grep privacy_guardian | awk '{print $4, $1, $2, $3}' || true
    fi
    
    exit 0
}

# Download from S3 if needed
download_from_s3() {
    local s3_path="$1"
    local filename=$(basename "$s3_path")
    local local_path="$BACKUP_DIR/$filename"
    
    if [ -f "$local_path" ]; then
        log "Backup already exists locally: $local_path"
        echo "$local_path"
        return
    fi
    
    log "Downloading from S3: $s3_path"
    aws s3 cp "$s3_path" "$local_path"
    
    # Also download checksum
    aws s3 cp "${s3_path}.sha256" "${local_path}.sha256" 2>/dev/null || true
    
    echo "$local_path"
}

# Verify backup integrity
verify_backup() {
    local backup_file="$1"
    
    log "Verifying backup integrity..."
    
    # Check if file exists
    if [ ! -f "$backup_file" ]; then
        error "Backup file not found: $backup_file"
        exit 1
    fi
    
    # Check checksum if available
    if [ -f "${backup_file}.sha256" ]; then
        cd "$(dirname "$backup_file")"
        if sha256sum -c "$(basename "$backup_file").sha256" > /dev/null 2>&1; then
            success "Checksum verification passed"
        else
            error "Checksum verification failed!"
            exit 1
        fi
    else
        warn "No checksum file found, skipping verification"
    fi
    
    # Check if file is valid SQL (decompress first if needed)
    local test_file="$backup_file"
    local temp_file=""
    
    if [[ "$backup_file" == *.gz ]]; then
        temp_file=$(mktemp)
        log "Decompressing for validation..."
        gunzip -c "$backup_file" > "$temp_file"
        test_file="$temp_file"
    fi
    
    # Check first few lines for SQL content
    if ! head -5 "$test_file" | grep -q "CREATE\|INSERT\|DROP\|--"; then
        error "File does not appear to be a valid SQL backup"
        [ -n "$temp_file" ] && rm -f "$temp_file"
        exit 1
    fi
    
    [ -n "$temp_file" ] && rm -f "$temp_file"
    success "Backup file validation passed"
}

# Test restore without applying
test_restore() {
    local backup_file="$1"
    local test_db="${MYSQL_DATABASE}_test_$(date +%s)"
    
    log "Testing restore to temporary database: $test_db"
    
    # Create test database
    mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
        -e "CREATE DATABASE IF NOT EXISTS $test_db;"
    
    # Decompress if needed
    local restore_file="$backup_file"
    local temp_file=""
    
    if [[ "$backup_file" == *.gz ]]; then
        temp_file=$(mktemp)
        log "Decompressing backup..."
        gunzip -c "$backup_file" > "$temp_file"
        restore_file="$temp_file"
    fi
    
    # Decrypt if needed
    if [[ "$backup_file" == *.gpg ]]; then
        temp_file=$(mktemp)
        log "Decrypting backup..."
        gpg --decrypt --output "$temp_file" "$restore_file"
        restore_file="$temp_file"
    fi
    
    # Test restore
    log "Testing restore (this may take a few minutes)..."
    if mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
        "$test_db" < "$restore_file"; then
        success "Test restore successful"
        
        # Verify row counts
        log "Verifying restored data..."
        mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
            -e "SHOW TABLES; SELECT COUNT(*) as brokers FROM brokers; SELECT COUNT(*) as requests FROM deletion_requests;" \
            "$test_db"
    else
        error "Test restore failed!"
        mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
            -e "DROP DATABASE IF EXISTS $test_db;"
        [ -n "$temp_file" ] && rm -f "$temp_file"
        exit 1
    fi
    
    # Clean up test database
    mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
        -e "DROP DATABASE IF EXISTS $test_db;"
    
    [ -n "$temp_file" ] && rm -f "$temp_file"
    
    log "Test completed successfully"
    log "Backup is valid and can be restored"
}

# Main restore function
restore_database() {
    local backup_file="$1"
    local force=${2:-false}
    
    # Verify backup
    verify_backup "$backup_file"
    
    # Confirm unless forced
    if [ "$force" != "true" ]; then
        echo ""
        warn "This will OVERWRITE the current database: $MYSQL_DATABASE"
        echo "Backup file: $backup_file"
        echo ""
        read -p "Are you sure? Type 'yes' to continue: " confirm
        if [ "$confirm" != "yes" ]; then
            log "Restore cancelled by user"
            exit 0
        fi
    fi
    
    # Create current backup before restore
    log "Creating safety backup of current database..."
    SAFETY_BACKUP="$BACKUP_DIR/safety_backup_$(date +%Y%m%d_%H%M%S).sql"
    mysqldump -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
        --single-transaction --quick "$MYSQL_DATABASE" > "$SAFETY_BACKUP"
    gzip "$SAFETY_BACKUP"
    success "Safety backup created: ${SAFETY_BACKUP}.gz"
    
    # Decompress if needed
    local restore_file="$backup_file"
    local temp_file=""
    
    if [[ "$backup_file" == *.gz ]]; then
        log "Decompressing backup..."
        temp_file=$(mktemp)
        gunzip -c "$backup_file" > "$temp_file"
        restore_file="$temp_file"
    fi
    
    # Decrypt if needed
    if [[ "$backup_file" == *.gpg ]]; then
        log "Decrypting backup..."
        temp_file2=$(mktemp)
        gpg --decrypt --output "$temp_file2" "$restore_file"
        restore_file="$temp_file2"
        [ -n "$temp_file" ] && rm -f "$temp_file"
        temp_file="$temp_file2"
    fi
    
    # Perform restore
    log "Restoring database (this may take a few minutes)..."
    
    if mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
        "$MYSQL_DATABASE" < "$restore_file"; then
        success "Database restored successfully!"
        
        # Verify
        log "Verifying restored database..."
        mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
            -e "
            SELECT 'Brokers' as table_name, COUNT(*) as count FROM brokers
            UNION ALL
            SELECT 'Deletion Requests', COUNT(*) FROM deletion_requests
            UNION ALL
            SELECT 'Run History', COUNT(*) FROM run_history
            UNION ALL
            SELECT 'Audit Log', COUNT(*) FROM audit_log;
        " "$MYSQL_DATABASE"
    else
        error "Restore failed!"
        log "Attempting to restore from safety backup..."
        
        if gunzip -c "${SAFETY_BACKUP}.gz" | mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} "$MYSQL_DATABASE"; then
            success "Safety restore successful"
        else
            error "Safety restore also failed! Manual intervention required."
        fi
        
        [ -n "$temp_file" ] && rm -f "$temp_file"
        exit 1
    fi
    
    # Cleanup
    [ -n "$temp_file" ] && rm -f "$temp_file"
    
    success "Restore completed successfully!"
    log "Safety backup kept at: ${SAFETY_BACKUP}.gz"
}

# Parse arguments
TEST_MODE=false
FORCE=false
BACKUP_FILE=""

while [[ $# -gt 0 ]]; do
    case $1 in
        -l|--list)
            list_backups
            ;;
        -t|--test)
            TEST_MODE=true
            shift
            ;;
        -f|--force)
            FORCE=true
            shift
            ;;
        -h|--help)
            usage
            ;;
        -*)
            error "Unknown option: $1"
            usage
            ;;
        *)
            BACKUP_FILE="$1"
            shift
            ;;
    esac
done

if [ -z "$BACKUP_FILE" ]; then
    error "No backup file specified"
    usage
fi

# Handle S3 paths
if [[ "$BACKUP_FILE" == s3://* ]]; then
    BACKUP_FILE=$(download_from_s3 "$BACKUP_FILE")
fi

# Convert to absolute path
if [ ! -f "$BACKUP_FILE" ]; then
    BACKUP_FILE="$BACKUP_DIR/$BACKUP_FILE"
fi

# Execute
if [ "$TEST_MODE" = true ]; then
    test_restore "$BACKUP_FILE"
else
    restore_database "$BACKUP_FILE" "$FORCE"
fi
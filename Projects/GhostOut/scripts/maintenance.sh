#!/bin/bash

# Privacy Guardian Maintenance Script
# Run weekly for database optimization and health checks

set -euo pipefail

# Configuration
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
source "$PROJECT_ROOT/config/.env" 2>/dev/null || true

MYSQL_HOST="${MYSQL_HOST:-localhost}"
MYSQL_PORT="${MYSQL_PORT:-3306}"
MYSQL_USER="${MYSQL_USER:-root}"
MYSQL_PASSWORD="${MYSQL_PASSWORD:-}"
MYSQL_DATABASE="${MYSQL_DATABASE:-privacy_guardian}"
SCREENSHOTS_DIR="${SCREENSHOTS_DIR:-$PROJECT_ROOT/automation/screenshots}"
LOGS_DIR="${LOGS_DIR:-$PROJECT_ROOT/logs}"
ARCHIVE_DIR="${ARCHIVE_DIR:-$PROJECT_ROOT/archive}"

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

# Health check report
REPORT_FILE="$PROJECT_ROOT/logs/maintenance_$(date +%Y%m%d).log"
mkdir -p "$LOGS_DIR" "$ARCHIVE_DIR"

log "Starting Privacy Guardian maintenance..." | tee "$REPORT_FILE"

# ============================================
# 1. DATABASE HEALTH CHECK
# ============================================
log "Running database health checks..." | tee -a "$REPORT_FILE"

# Check table integrity
log "Checking table integrity..." | tee -a "$REPORT_FILE"
mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -e "CHECK TABLE brokers, deletion_requests, run_history, audit_log, broker_responses;" \
    "$MYSQL_DATABASE" | tee -a "$REPORT_FILE"

# Check for slow queries
log "Analyzing slow queries..." | tee -a "$REPORT_FILE"
mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -e "SELECT * FROM mysql.slow_log ORDER BY start_time DESC LIMIT 10;" 2>/dev/null | tee -a "$REPORT_FILE" || true

# ============================================
# 2. DATABASE OPTIMIZATION
# ============================================
log "Optimizing database tables..." | tee -a "$REPORT_FILE"

# Optimize fragmented tables
mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -e "OPTIMIZE TABLE brokers, deletion_requests, run_history, audit_log, broker_responses;" \
    "$MYSQL_DATABASE" | tee -a "$REPORT_FILE"

# Update table statistics
log "Updating table statistics..." | tee -a "$REPORT_FILE"
mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -e "ANALYZE TABLE brokers, deletion_requests, run_history, audit_log, broker_responses;" \
    "$MYSQL_DATABASE" | tee -a "$REPORT_FILE"

# ============================================
# 3. DATA QUALITY CHECKS
# ============================================
log "Running data quality checks..." | tee -a "$REPORT_FILE"

# Find orphaned records
echo "" >> "$REPORT_FILE"
echo "=== ORPHANED RECORDS ===" >> "$REPORT_FILE"
mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -e "
    SELECT 'deletion_requests with missing brokers' as check_type, COUNT(*) as count
    FROM deletion_requests dr
    LEFT JOIN brokers b ON dr.broker_id = b.id
    WHERE dr.broker_id IS NOT NULL AND b.id IS NULL
    UNION ALL
    SELECT 'audit_log with missing brokers', COUNT(*)
    FROM audit_log al
    LEFT JOIN brokers b ON al.broker_id = b.id
    WHERE al.broker_id IS NOT NULL AND b.id IS NULL;
" "$MYSQL_DATABASE" | tee -a "$REPORT_FILE"

# Find duplicate brokers
echo "" >> "$REPORT_FILE"
echo "=== POTENTIAL DUPLICATES ===" >> "$REPORT_FILE"
mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -e "
    SELECT canonical_domain, COUNT(*) as count
    FROM brokers
    GROUP BY canonical_domain
    HAVING count > 1;
" "$MYSQL_DATABASE" | tee -a "$REPORT_FILE"

# Find brokers with no contact info
echo "" >> "$REPORT_FILE"
echo "=== BROKERS MISSING OPT-OUT INFO ===" >> "$REPORT_FILE"
mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -e "
    SELECT broker_name, canonical_domain, optout_method
    FROM brokers
    WHERE is_active = TRUE
      AND optout_method = 'unknown'
      OR (optout_url IS NULL AND optout_email IS NULL);
" "$MYSQL_DATABASE" | tee -a "$REPORT_FILE"

# ============================================
# 4. STATISTICS GENERATION
# ============================================
log "Generating statistics..." | tee -a "$REPORT_FILE"

echo "" >> "$REPORT_FILE"
echo "=== MONTHLY STATISTICS ===" >> "$REPORT_FILE"
mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -e "
    SELECT 
        DATE_FORMAT(started_at, '%Y-%m') as month,
        COUNT(*) as total_runs,
        SUM(brokers_discovered) as discovered,
        SUM(requests_sent) as sent,
        SUM(requests_failed) as failed,
        ROUND(SUM(requests_sent) / NULLIF(SUM(requests_sent) + SUM(requests_failed), 0) * 100, 2) as success_rate
    FROM run_history
    WHERE started_at >= DATE_SUB(NOW(), INTERVAL 6 MONTH)
    GROUP BY DATE_FORMAT(started_at, '%Y-%m')
    ORDER BY month DESC;
" "$MYSQL_DATABASE" | tee -a "$REPORT_FILE"

# ============================================
# 5. CLEANUP OLD DATA
# ============================================
log "Running cleanup tasks..." | tee -a "$REPORT_FILE"

# Archive old screenshots (older than 90 days)
ARCHIVE_SCREENSHOTS_DIR="$ARCHIVE_DIR/screenshots_$(date +%Y%m)"
if [ -d "$SCREENSHOTS_DIR" ]; then
    log "Archiving old screenshots..." | tee -a "$REPORT_FILE"
    mkdir -p "$ARCHIVE_SCREENSHOTS_DIR"
    find "$SCREENSHOTS_DIR" -type f -mtime +90 -exec mv {} "$ARCHIVE_SCREENSHOTS_DIR/" \; 2>/dev/null || true
    
    # Compress archived screenshots
    if [ -d "$ARCHIVE_SCREENSHOTS_DIR" ] && [ "$(ls -A "$ARCHIVE_SCREENSHOTS_DIR" 2>/dev/null)" ]; then
        tar czf "${ARCHIVE_SCREENSHOTS_DIR}.tar.gz" -C "$ARCHIVE_DIR" "screenshots_$(date +%Y%m)"
        rm -rf "$ARCHIVE_SCREENSHOTS_DIR"
        success "Screenshots archived: ${ARCHIVE_SCREENSHOTS_DIR}.tar.gz" | tee -a "$REPORT_FILE"
    fi
fi

# Clean up old audit logs (keep 1 year)
log "Cleaning up old audit logs..." | tee -a "$REPORT_FILE"
BEFORE_COUNT=$(mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -N -e "SELECT COUNT(*) FROM audit_log WHERE created_at < DATE_SUB(NOW(), INTERVAL 1 YEAR);" "$MYSQL_DATABASE" 2>/dev/null)
mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -e "DELETE FROM audit_log WHERE created_at < DATE_SUB(NOW(), INTERVAL 1 YEAR);" "$MYSQL_DATABASE" 2>/dev/null || true
success "Removed $BEFORE_COUNT old audit log entries" | tee -a "$REPORT_FILE"

# Clean up old completed deletion requests (keep 2 years)
log "Cleaning up old deletion requests..." | tee -a "$REPORT_FILE"
BEFORE_COUNT=$(mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -N -e "SELECT COUNT(*) FROM deletion_requests WHERE status = 'completed' AND completed_at < DATE_SUB(NOW(), INTERVAL 2 YEAR);" "$MYSQL_DATABASE" 2>/dev/null)
mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -e "DELETE FROM deletion_requests WHERE status = 'completed' AND completed_at < DATE_SUB(NOW(), INTERVAL 2 YEAR);" "$MYSQL_DATABASE" 2>/dev/null || true
success "Removed $BEFORE_COUNT old completed requests" | tee -a "$REPORT_FILE"

# ============================================
# 6. ARCHIVE OLD RUNS
# ============================================
log "Archiving old run history..." | tee -a "$REPORT_FILE"

# Export runs older than 1 year to CSV
ARCHIVE_FILE="$ARCHIVE_DIR/run_history_$(date +%Y%m%d).csv"
mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -e "
    SELECT * FROM run_history
    WHERE started_at < DATE_SUB(NOW(), INTERVAL 1 YEAR)
    INTO OUTFILE '$ARCHIVE_FILE'
    FIELDS TERMINATED BY ','
    ENCLOSED BY '\"'
    LINES TERMINATED BY '\n';
" "$MYSQL_DATABASE" 2>/dev/null || {
    # Fallback if INTO OUTFILE doesn't work
    mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
        -e "SELECT * FROM run_history WHERE started_at < DATE_SUB(NOW(), INTERVAL 1 YEAR);" \
        "$MYSQL_DATABASE" > "$ARCHIVE_FILE"
}

gzip "$ARCHIVE_FILE" 2>/dev/null || true
success "Old runs archived to: ${ARCHIVE_FILE}.gz" | tee -a "$REPORT_FILE"

# Delete archived runs from database
mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -e "DELETE FROM run_history WHERE started_at < DATE_SUB(NOW(), INTERVAL 1 YEAR);" "$MYSQL_DATABASE" 2>/dev/null || true

# ============================================
# 7. DISK SPACE CHECK
# ============================================
log "Checking disk space..." | tee -a "$REPORT_FILE"

# Check database size
echo "" >> "$REPORT_FILE"
echo "=== DATABASE SIZES ===" >> "$REPORT_FILE"
mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -e "
    SELECT 
        table_name AS 'Table',
        ROUND(((data_length + index_length) / 1024 / 1024), 2) AS 'Size (MB)'
    FROM information_schema.TABLES
    WHERE table_schema = '$MYSQL_DATABASE'
    ORDER BY (data_length + index_length) DESC;
" "$MYSQL_DATABASE" | tee -a "$REPORT_FILE"

# Check file sizes
echo "" >> "$REPORT_FILE"
echo "=== FILE SYSTEM SIZES ===" >> "$REPORT_FILE"
du -sh "$BACKUP_DIR" 2>/dev/null | tee -a "$REPORT_FILE" || true
du -sh "$SCREENSHOTS_DIR" 2>/dev/null | tee -a "$REPORT_FILE" || true
du -sh "$ARCHIVE_DIR" 2>/dev/null | tee -a "$REPORT_FILE" || true
du -sh "$LOGS_DIR" 2>/dev/null | tee -a "$REPORT_FILE" || true

# ============================================
# 8. INDEX OPTIMIZATION
# ============================================
log "Checking index usage..." | tee -a "$REPORT_FILE"

mysql -h "$MYSQL_HOST" -P "$MYSQL_PORT" -u "$MYSQL_USER" ${MYSQL_PASSWORD:+-p"$MYSQL_PASSWORD"} \
    -e "
    SELECT 
        table_name,
        index_name,
        cardinality
    FROM information_schema.STATISTICS
    WHERE table_schema = '$MYSQL_DATABASE'
    ORDER BY table_name, index_name;
" "$MYSQL_DATABASE" | tee -a "$REPORT_FILE"

# ============================================
# 9. SUMMARY
# ============================================
log "Maintenance complete!" | tee -a "$REPORT_FILE"

echo "" >> "$REPORT_FILE"
echo "=== MAINTENANCE SUMMARY ===" >> "$REPORT_FILE"
echo "Completed: $(date)" >> "$REPORT_FILE"
echo "Report: $REPORT_FILE" >> "$REPORT_FILE"

# Send notification if configured
if [ -n "$NOTIFY_EMAIL" ]; then
    log "Sending maintenance report to $NOTIFY_EMAIL"
    mail -s "Privacy Guardian Weekly Maintenance Report" \
        -A "$REPORT_FILE" \
        "$NOTIFY_EMAIL" < "$REPORT_FILE" || true
fi

success "Maintenance script completed successfully!"
cat "$REPORT_FILE"
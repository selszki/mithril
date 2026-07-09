#!/bin/bash
# GhostOut Backup Script
# Run manually or add to crontab: 0 2 * * * /path/to/backup.sh

set -e

# Configuration
DB_NAME="ghostout"
DB_USER="your_mysql_user"
DB_PASS="your_mysql_password"
BACKUP_DIR="/home/workspace/backups"
DATE=$(date +%Y-%m-%d_%H%M%S)
BACKUP_FILE="$BACKUP_DIR/ghostout_$DATE.sql.gz"

# Create backup directory if it doesn't exist
mkdir -p "$BACKUP_DIR"

# Check if MySQL is running
if ! mysql -u "$DB_USER" -p"$DB_PASS" -e "USE $DB_NAME;" 2>/dev/null; then
    echo "ERROR: Cannot connect to MySQL database"
    exit 1
fi

# Create backup
echo "Creating backup of $DB_NAME..."
mysqldump -u "$DB_USER" -p"$DB_PASS" "$DB_NAME" | gzip > "$BACKUP_FILE"

# Get file size
SIZE=$(du -h "$BACKUP_FILE" | cut -f1)

echo "✅ Backup created: $BACKUP_FILE (Size: $SIZE)"

# Keep only last 7 backups (rotate old ones)
cd "$BACKUP_DIR"
ls -t ghostout_*.sql.gz | tail -n +8 | xargs -r rm 2>/dev/null || true

echo "🗑️ Old backups cleaned (keeping last 7)"

# Also backup the workspace configs
tar -czf "$BACKUP_DIR/ghostout_configs_$DATE.tar.gz" \
    /home/workspace/ghostout-internal/n8n-workflow/ \
    /home/workspace/ghostout-internal/scripts/ 2>/dev/null || true

echo "✅ Config backup also created"

# Final summary
echo ""
echo "=== Backup Summary ==="
echo "Database: $DB_NAME"
echo "Backup: $BACKUP_FILE"
echo "Size: $SIZE"
echo "Configs: $BACKUP_DIR/ghostout_configs_$DATE.tar.gz"
echo "========================"
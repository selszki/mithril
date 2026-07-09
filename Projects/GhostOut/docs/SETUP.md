# GhostOut Internal - Setup Guide

## Prerequisites

- MySQL 8.0+ installed and running
- n8n installed (self-hosted)
- Node.js 18+ (for dashboard)
- 15 minutes of setup time

---

## Step 1: Database Setup

### Create Database

```bash
mysql -u root -p
```

```sql
CREATE DATABASE IF NOT EXISTS ghostout;
USE ghostout;
```

### Run Initialization Script

```bash
mysql -u root -p ghostout < scripts/init-database.sql
mysql -u root -p ghostout < scripts/seed-brokers.sql
```

Or paste the contents of `scripts/init-database.sql` directly into MySQL Workbench/phpmyadmin.

### Update Your Personal Info

```sql
-- Edit these values with YOUR real data
UPDATE personal_info 
SET 
    full_name = 'YOUR ACTUAL NAME',
    email = 'your-real@email.com',
    phone = '+15551234567',
    dob = '1990-01-15',
    current_address = '123 Main St, San Francisco, CA 94102',
    city = 'San Francisco',
    state = 'CA',
    zip = '94102',
    jurisdiction = 'CCPA/CPRA'
WHERE id = 1;

-- Add your previous addresses
INSERT INTO previous_addresses (personal_info_id, address) VALUES
(1, '456 Old Street, Los Angeles, CA 90001'),
(1, '789 Previous Ave, Seattle, WA 98101');
```

---

## Step 2: Install n8n (If Not Already)

### Option A: Docker

```bash
docker run -d \
  --name n8n \
  -p 5678:5678 \
  -v n8n_data:/home/node/.n8n \
  -e N8N_BASIC_AUTH_ACTIVE=true \
  -e N8N_BASIC_AUTH_USER=admin \
  -e N8N_BASIC_AUTH_PASSWORD=YOUR_PASSWORD \
  n8nio/n8n
```

### Option B: NPM

```bash
npm install -g n8n
n8n start
```

### Option C: Digital Ocean App Platform

1. Create new App
2. Select "Web Service"
3. Repository: n8n repository
4. Build Command: `npm start`
5. Add Environment Variable: `N8N_BASIC_AUTH_ACTIVE=true`

---

## Step 3: Import n8n Workflow

### Method 1: UI Import

1. Open n8n (http://localhost:5678)
2. Click "Workflows" → "Import from JSON"
3. Paste contents of `n8n-workflow/GHOSTOUT_PRIMARY.json`

### Method 2: CLI Import

```bash
n8n import:workflow --input=n8n-workflow/GHOSTOUT_PRIMARY.json
```

---

## Step 4: Configure MySQL Node in n8n

1. Open the imported workflow
2. Find "MySQL" nodes (there are several)
3. For each MySQL node:
   - Click to edit
   - Add your MySQL credentials:
     - Host: localhost (or your remote host)
     - Port: 3306
     - Database: ghostout
     - User: your_mysql_user
     - Password: your_mysql_password
4. Save each credential

---

## Step 5: Set Environment Variables

In n8n, go to Settings → Variables or create a `.env` file:

```bash
# Your Personal Information
PRIVACY_FULL_NAME=John Doe
PRIVACY_EMAIL=john@example.com
PRIVACY_PHONE=+15551234567
PRIVACY_DOB=1990-01-15
PRIVACY_CURRENT_ADDRESS=123 Main St, San Francisco, CA 94102
PRIVACY_PREVIOUS_ADDRESSES=456 Oak Ave, Los Angeles CA 90001|789 Pine Rd, Seattle WA 98101
PRIVACY_CITY=San Francisco
PRIVACY_STATE=CA
PRIVACY_ZIP=94102
PRIVACY_JURISDICTION=CCPA/CPRA
PRIVACY_BASIS=CCPA/CPRA

# Notification Email (where you receive reports)
NOTIFICATION_EMAIL=your@email.com
SMTP_HOST=smtp.your-email-provider.com
SMTP_PORT=587
SMTP_USER=your@email.com
SMTP_PASS=your-email-password

# Workflow Settings
RATE_LIMIT_DELAY=3000
MAX_RETRIES=3
```

---

## Step 6: Test the Workflow

### Run Once Manually

1. In n8n, open the GhostOut workflow
2. Click "Test Workflow" (play button)
3. Watch the execution in real-time
4. Check for errors in the output panel

### Verify Database Updates

```sql
-- Check run history was created
SELECT * FROM run_history ORDER BY created_at DESC LIMIT 5;

-- Check removal requests were logged
SELECT * FROM removal_requests ORDER BY request_date DESC LIMIT 10;

-- Check broker statuses were updated
SELECT name, status, last_tried FROM brokers LIMIT 20;
```

---

## Step 7: Schedule Monthly Runs

### In n8n

1. Open the workflow
2. Click the "Monthly Trigger" node (first node)
3. Verify settings:
   - Mode: "On a monthly basis"
   - Month Day: 1
   - Hour: 9
   - Minute: 0
4. Toggle workflow to "Active"

### Alternative: Cron (Outside n8n)

```bash
# Run the n8n workflow via CLI every month
0 9 1 * * /usr/local/bin/n8n execute --id=YOUR_WORKFLOW_ID
```

---

## Step 8: Optional - Set Up Dashboard

If you want the web dashboard:

```bash
cd ghostout-internal
bun install
bun run dev
```

Dashboard will be available at http://localhost:3000

---

## Troubleshooting

### MySQL Connection Failed

1. Verify MySQL is running: `systemctl status mysql`
2. Check credentials in n8n
3. Test connection: `mysql -u ghostout_user -p -e "SHOW DATABASES;"`
4. Ensure port 3306 is accessible

### Email Not Sending

1. Check SMTP settings
2. For Gmail: Enable 2FA and use App Password
3. Test with: `echo "test" | mail -s "test" your@email.com`

### Workflow Stuck on "Running"

1. Check n8n logs: `docker logs n8n` (or `pm2 logs n8n`)
2. Increase timeout in workflow settings
3. Manually stop execution if needed

### Broker Removal Failing

1. Check if removal URL changed (brokers update these frequently)
2. Verify CAPTCHA requirements (some need manual solving)
3. Check if broker requires postal mail verification

---

## Maintenance

### Monthly

- Check run history for failures
- Update broker removal URLs if changed
- Review and refine email templates

### Quarterly

- Run manual verification on random brokers
- Update success rates in broker database
- Add new brokers discovered

### Annually

- Full audit of all personal data points
- Review privacy policy changes
- Test backup/restore procedures

---

## Security Notes

- [ ] Change default n8n password
- [ ] Use strong MySQL password
- [ ] Enable SSL for MySQL connections
- [ ] Use environment variables, not hardcoded secrets
- [ ] Regular backups (see `scripts/backup.sh`)

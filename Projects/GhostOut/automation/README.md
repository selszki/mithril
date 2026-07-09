# Privacy Guardian Browser Automation

Automated web form submission for data broker opt-outs using Playwright.

## Overview

This module handles complex opt-out forms that require browser automation:
- Multi-step forms with record search
- Dynamic form fields
- CAPTCHA detection
- Screenshot capture for audit trail
- Automatic retry logic

## Architecture

```
n8n Workflow ──▶ Automation Service ──▶ Playwright ──▶ Data Broker Site
                    │                      │
                    ▼                      ▼
              MySQL Logging          Screenshots
```

## Supported Brokers

| Broker | Domain | Method | CAPTCHA | Notes |
|--------|--------|--------|---------|-------|
| Intelius | intelius.com | Multi-step | Sometimes | Search → Select → Submit |
| Spokeo | spokeo.com | Multi-step | Rare | Profile URL required |
| Whitepages | whitepages.com | Multi-step | No | Search → Remove |
| BeenVerified | beenverified.com | Multi-step | Sometimes | 3-step process |
| TruthFinder | truthfinder.com | Multi-step | Sometimes | Similar to BeenVerified |
| Instant Checkmate | instantcheckmate.com | Multi-step | Sometimes | Same parent as TruthFinder |
| Acxiom | acxiom.com | Single-form | No | Major data broker |
| Experian | experian.com | Single-form | No | Credit bureau |
| Equifax | equifax.com | Single-form | No | Credit bureau |
| TransUnion | transunion.com | Single-form | No | Credit bureau |
| LexisNexis | lexisnexis.com | Single-form | No | Legal/data broker |

## API Endpoints

### POST /api/optout
Submit an opt-out form.

**Request Body:**
```json
{
  "broker_name": "Intelius",
  "broker_domain": "intelius.com",
  "optout_url": "https://www.intelius.com/opt-out",
  "personal_info": {
    "full_name": "John Doe",
    "first_name": "John",
    "last_name": "Doe",
    "current_address": "123 Main St",
    "email": "john@example.com",
    "phone": "555-123-4567",
    "city": "Los Angeles",
    "state": "CA",
    "zip": "90210"
  },
  "legal_basis": "CCPA/CPRA",
  "jurisdiction": "US-CA",
  "run_id": "run-2026-01-15-abc123"
}
```

**Response:**
```json
{
  "success": true,
  "status": "success",
  "message": "Opt-out form submitted successfully",
  "confirmation_text": "Thank you for your request...",
  "screenshots": [
    {
      "name": "search_existing",
      "path": "/screenshots/intelius_search_existing_run-abc_1642381200000.png",
      "description": "After search_existing",
      "timestamp": "2026-01-15T14:00:00.000Z"
    }
  ],
  "form_data_submitted": {
    "first_name": "John",
    "last_name": "Doe",
    "state": "CA",
    "email": "john@example.com"
  },
  "detected_captcha": false,
  "requires_manual": false,
  "estimated_time": "24-48 hours"
}
```

### GET /api/brokers
List supported brokers.

**Response:**
```json
[
  {
    "domain": "intelius.com",
    "name": "Intelius",
    "method": "web_form",
    "confidence": 0.9
  }
]
```

### GET /health
Health check endpoint.

## Installation

### Prerequisites
- Node.js 18+ or Bun
- Chromium (Playwright will install automatically)

### Setup

```bash
cd automation
bun install
bunx playwright install chromium
```

### Environment Variables

Create `.env` file:

```bash
PORT=3002
HEADLESS=true
SCREENSHOTS_DIR=./screenshots
MYSQL_HOST=localhost
MYSQL_PORT=3306
MYSQL_USER=root
MYSQL_PASSWORD=your_password
MYSQL_DATABASE=privacy_guardian
```

### Running

Development mode (with hot reload):
```bash
bun run dev
```

Production mode:
```bash
bun run build
bun run start
```

## Configuration

### Site Configurations

Site configurations define how to interact with each data broker's opt-out form. Edit `src/site-configs.ts` to add or modify brokers.

**Example Configuration:**

```typescript
{
  domain: 'example.com',
  name: 'Example Broker',
  optout_url: 'https://example.com/opt-out',
  form_steps: [
    {
      name: 'fill_form',
      url: 'https://example.com/opt-out',
      actions: [
        { type: 'fill', selector: 'input[name="name"]', field_name: 'full_name', value: '{{full_name}}' },
        { type: 'fill', selector: 'input[name="email"]', field_name: 'email', value: '{{email}}' },
        { type: 'click', selector: 'button[type="submit"]' },
        { type: 'wait', timeout: 5000 },
      ],
      wait_for: '.confirmation',
    },
  ],
  success_indicators: ['success', 'confirmation'],
  failure_indicators: ['error', 'failed'],
}
```

### Action Types

| Action | Description | Required Fields |
|--------|-------------|-----------------|
| `navigate` | Navigate to URL | `value` (URL) |
| `fill` | Fill input field | `selector`, `field_name`, `value` |
| `click` | Click element | `selector` |
| `select` | Select dropdown option | `selector`, `option` |
| `check` | Check checkbox | `selector` |
| `wait` | Wait N milliseconds | `timeout` |
| `screenshot` | Capture screenshot | `name`, `description` |
| `javascript` | Execute JavaScript | `value` (JS code) |

### Template Variables

Use these placeholders in action values:

| Variable | Description |
|----------|-------------|
| `{{full_name}}` | Full name |
| `{{first_name}}` | First name |
| `{{last_name}}` | Last name |
| `{{email}}` | Email address |
| `{{phone}}` | Phone number |
| `{{current_address}}` | Street address |
| `{{city}}` | City |
| `{{state}}` | State |
| `{{zip}}` | ZIP code |
| `{{dob}}` | Date of birth |

## Integration with n8n

The automation service is called by the n8n workflow `automation-web-form-processor.json`.

### Configuration

1. Import the workflow into n8n
2. Set environment variable: `PG_AUTOMATION_URL=http://localhost:3002`
3. Ensure the automation service is running

### Workflow Steps

1. **Filter Web Form Brokers** - Get only brokers with `web_form` method
2. **Split In Batches** - Process one broker at a time
3. **Prepare Request** - Format personal info for the API
4. **HTTP: Submit Web Form** - Call automation service
5. **Process Result** - Parse response and determine status
6. **MySQL: Log Request** - Save to deletion_requests table
7. **Send: Summary Email** - Report results

## CAPTCHA Handling

When CAPTCHA is detected:
1. Automation stops and captures screenshot
2. Status is set to `captcha_detected`
3. Manual intervention is flagged
4. User receives notification with screenshot

### CAPTCHA Solving Integration (Optional)

To add CAPTCHA solving, modify `src/optout-service.ts`:

```typescript
if (detectedCaptcha && process.env.CAPTCHA_API_KEY) {
  const solution = await solveCaptcha(page, config.captcha_selector)
  await page.locator(config.captcha_input_selector).fill(solution)
}
```

## Screenshots

Screenshots are saved to the configured directory with naming convention:

```
{broker_name}_{step_name}_{run_id_short}_{timestamp}.png
```

Example: `intelius_search_existing_run-abc_1642381200000.png`

## Troubleshooting

### Browser Won't Start

```bash
# Install dependencies for headless Chrome
apt-get update && apt-get install -y \
  libnss3 \
  libatk-bridge2.0-0 \
  libxcomposite1 \
  libxdamage1 \
  libxrandr2 \
  libgbm1 \
  libasound2 \
  libpangocairo-1.0-0 \
  libgtk-3-0
```

### Timeouts

Increase timeout values in site configurations:

```typescript
{ type: 'wait', timeout: 10000 }  // Increase from 5000
```

### Element Not Found

Check if site changed their HTML structure:

1. Enable headless mode: `HEADLESS=false`
2. Run manually and observe browser
3. Update selectors in site configuration
4. Test again

### Rate Limiting

If brokers block your IP:
- Use residential proxy service
- Increase delays between requests
- Rotate user agents

## Performance

- Browser instance is reused for efficiency
- Each request gets a fresh browser context
- Screenshots saved asynchronously
- Average processing time: 5-15 seconds per form

## Security Considerations

- Screenshots may contain PII - secure the directory
- Use HTTPS in production
- Store personal info only in memory during processing
- Clear browser context after each request
- Consider running in isolated environment (Docker)

## Docker Deployment

```dockerfile
FROM mcr.microsoft.com/playwright:v1.40.0-jammy

WORKDIR /app
COPY package*.json ./
RUN npm install
COPY . .

EXPOSE 3002

CMD ["npm", "run", "start"]
```

```bash
docker build -t pg-automation .
docker run -p 3002:3002 -v $(pwd)/screenshots:/app/screenshots pg-automation
```

## Adding New Brokers

1. Research the opt-out process manually
2. Create site configuration in `src/site-configs.ts`
3. Test locally with `HEADLESS=false`
4. Update broker record in database:
   ```sql
   UPDATE brokers 
   SET optout_method = 'web_form', 
       optout_url = 'https://...' 
   WHERE canonical_domain = 'newbroker.com';
   ```
5. Deploy and monitor

## Monitoring

Watch for:
- High failure rates on specific brokers
- CAPTCHA increases
- Site structure changes
- Long processing times

All events are logged to MySQL `audit_log` table.

## Related Documentation

- [Main Project README](../README.md)
- [n8n Workflows](../n8n/README.md)
- [Database Schema](../database/schema.sql)

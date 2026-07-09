# Data Discovery Module - Technical Specification

## Overview

The Data Discovery module is a comprehensive system for finding, tracking, and analyzing personal data across the internet. It enables agents to autonomously discover where user data exists, monitor for new appearances, and assess exposure risk.

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      Data Discovery Module                       │
├─────────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────┐         │
│  │   Scanners   │  │   Monitors   │  │   Analyzers  │         │
│  │              │  │              │  │              │         │
│  │ • People     │  │ • Breach     │  │ • Fingerprint│         │
│  │ • Social     │  │ • Change     │  │ • Risk       │         │
│  │ • Government │  │ • Schedule   │  │ • Correlation│         │
│  └──────┬───────┘  └──────┬───────┘  └──────┬───────┘         │
│         │                  │                  │                  │
│         └──────────────────┼──────────────────┘                  │
│                            ▼                                     │
│                  ┌──────────────────┐                            │
│                  │  Discovery API   │                            │
│                  │   (Hono + Bun)   │                            │
│                  └────────┬─────────┘                            │
│                           │                                      │
│         ┌─────────────────┼─────────────────┐                   │
│         ▼                 ▼                 ▼                     │
│  ┌────────────┐   ┌────────────┐   ┌────────────┐              │
│  │  Database  │   │  Storage   │   │  Alerts    │              │
│  │  (MariaDB) │   │  (Files)   │   │  (Notify)  │              │
│  └────────────┘   └────────────┘   └────────────┘              │
└─────────────────────────────────────────────────────────────────┘
```

## Core Components

### 1. People Search Scanner

**Purpose:** Find personal data across people-search sites

**Supported Sites:**
- Spokeo, BeenVerified, TruthFinder, Intelius
- Whitepages, AnyWho, Zabasearch
- FastPeopleSearch, That's Them, VK, Classmates

**Data Extracted:**
- Full name, aliases, maiden names
- Current and previous addresses
- Phone numbers (landline, mobile)
- Email addresses
- Age, DOB, birth year
- Relatives and associates
- Social media profiles

**Algorithm:**
```typescript
interface ScanResult {
  query: SearchQuery;
  site: string;
  found: boolean;
  confidence: number; // 0-1
  data: ExtractedData;
  timestamp: Date;
  screenshot?: Buffer;
}

async function scan(query: SearchQuery): Promise<ScanResult[]> {
  // 1. Generate search URLs for each site
  // 2. Execute with rate limiting (3s delay)
  // 3. Capture screenshots
  // 4. Extract data via OCR/regex
  // 5. Deduplicate and merge results
  // 6. Store in database
  // 7. Alert on new findings
}
```

### 2. Breach Monitor

**Purpose:** Track compromised credentials and breach appearances

**Sources:**
- Have I Been Pwned API
- Custom breach databases
- Dark web monitoring (optional)

**Alert Types:**
- New breach containing user data
- Password exposed in breach
- Email appeared in new breach
- Data classification (passwords, personal info, financial)

### 3. Screenshot + OCR Engine

**Purpose:** Enable agents to "see" and analyze web pages

**Pipeline:**
```typescript
interface ScreenshotJob {
  url: string;
  waitFor?: number; // ms
  selector?: string; // element to capture
  fullPage?: boolean;
}

async function captureAndOCR(job: ScreenshotJob): Promise<OCRResult> {
  // 1. Take screenshot with Playwright
  // 2. Save to archive
  // 3. Run Tesseract OCR
  // 4. Extract structured data
  // 5. Index for search
  // 6. Return text + metadata
}
```

**Use Cases:**
- Capture broker opt-out confirmation pages
- Archive found data for evidence
- OCR forms for data extraction
- Before/after comparison for verification

### 4. Data Fingerprint Tracker

**Purpose:** Detect sensitive data patterns anywhere they appear

**Fingerprints Tracked:**
```typescript
const FINGERPRINT_PATTERNS = {
  ssn: /\b\d{3}-\d{2}-\d{4}\b/g,
  creditCard: /\b(?:\d{4}[-\s]?){3}\d{4}\b/g,
  phone: /\b(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}\b/g,
  email: /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b/g,
  dob: /\b(?:0[1-9]|1[0-2])[\/\-](?:0[1-9]|[12]\d|3[01])[\/\-](?:19|20)\d{2}\b/g,
  driversLicense: /\b[A-Z]{1,2}\d{5,8}\b/g, // varies by state
  passport: /\b[A-Z]{1,2}\d{6,9}\b/g,
};
```

**Luhn Algorithm for Credit Cards:**
```typescript
function isValidCreditCard(number: string): boolean {
  // Standard Luhn check
  // Returns true if valid format, NOT if it's a real card
}
```

## Database Schema

### Tables

```sql
-- Discovered profiles from scans
CREATE TABLE discovered_profiles (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  scan_id VARCHAR(50) NOT NULL,
  source_site VARCHAR(255) NOT NULL,
  source_url VARCHAR(1000),
  
  -- Extracted data (JSON for flexibility)
  full_name VARCHAR(255),
  first_name VARCHAR(100),
  last_name VARCHAR(100),
  middle_name VARCHAR(100),
  maiden_name VARCHAR(100),
  aliases JSON,
  
  current_address JSON,
  previous_addresses JSON,
  
  phone_numbers JSON,
  email_addresses JSON,
  
  date_of_birth DATE,
  age INT,
  birth_year INT,
  
  relatives JSON,
  associates JSON,
  social_profiles JSON,
  
  -- Metadata
  confidence DECIMAL(3,2) DEFAULT 0.0,
  is_verified BOOLEAN DEFAULT FALSE,
  screenshot_path VARCHAR(500),
  
  -- Timestamps
  first_discovered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  last_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  verified_deleted_at TIMESTAMP NULL,
  
  FOREIGN KEY (user_id) REFERENCES users(id),
  INDEX idx_user_discovery (user_id, last_seen_at),
  INDEX idx_source (source_site)
);

-- Breach history
CREATE TABLE breach_history (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  breach_name VARCHAR(255) NOT NULL,
  breach_domain VARCHAR(255),
  breach_date DATE,
  data_classes JSON NOT NULL,
  
  -- Impact assessment
  emails_count INT DEFAULT 0,
  passwords_count INT DEFAULT 0,
  personal_info_count INT DEFAULT 0,
  financial_count INT DEFAULT 0,
  
  -- Alert status
  is_read BOOLEAN DEFAULT FALSE,
  is_resolved BOOLEAN DEFAULT FALSE,
  resolved_at TIMESTAMP NULL,
  
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (user_id) REFERENCES users(id),
  INDEX idx_user_breaches (user_id, created_at DESC)
);

-- Fingerprint occurrences
CREATE TABLE fingerprint_occurrences (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  fingerprint_type ENUM('ssn', 'credit_card', 'phone', 'email', 'dob', 'license', 'passport') NOT NULL,
  fingerprint_hash VARCHAR(64) NOT NULL, -- hashed for privacy
  masked_value VARCHAR(50) NOT NULL, -- e.g., "XXX-XX-1234"
  
  -- Where found
  source VARCHAR(100) NOT NULL, -- 'scan', 'manual', 'api', 'import'
  source_details VARCHAR(500),
  
  first_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  last_seen_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  times_seen INT DEFAULT 1,
  
  FOREIGN KEY (user_id) REFERENCES users(id),
  UNIQUE KEY unique_fingerprint (user_id, fingerprint_type, fingerprint_hash)
);

-- Scan history
CREATE TABLE scan_history (
  id INT AUTO_INCREMENT PRIMARY KEY,
  scan_id VARCHAR(50) NOT NULL UNIQUE,
  user_id INT NOT NULL,
  scan_type ENUM('people', 'breach', 'social', 'government', 'full') NOT NULL,
  
  -- Query parameters
  query_parameters JSON NOT NULL,
  
  -- Results
  sites_scanned INT DEFAULT 0,
  sites_with_results INT DEFAULT 0,
  profiles_found INT DEFAULT 0,
  new_findings INT DEFAULT 0,
  
  -- Performance
  duration_ms INT,
  started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  completed_at TIMESTAMP NULL,
  
  -- Status
  status ENUM('running', 'completed', 'failed', 'partial') DEFAULT 'running',
  error_message TEXT,
  
  FOREIGN KEY (user_id) REFERENCES users(id),
  INDEX idx_user_scans (user_id, started_at DESC)
);

-- Discovery alerts
CREATE TABLE discovery_alerts (
  id INT AUTO_INCREMENT PRIMARY KEY,
  user_id INT NOT NULL,
  
  alert_type ENUM('new_profile', 'new_breach', 'fingerprint_match', 'data_change', 'removal_needed') NOT NULL,
  severity ENUM('low', 'medium', 'high', 'critical') DEFAULT 'medium',
  
  title VARCHAR(255) NOT NULL,
  message TEXT NOT NULL,
  
  -- Related data
  related_profile_id INT,
  related_breach_id INT,
  related_fingerprint_id INT,
  
  -- Resolution
  is_read BOOLEAN DEFAULT FALSE,
  is_resolved BOOLEAN DEFAULT FALSE,
  resolved_at TIMESTAMP NULL,
  
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  
  FOREIGN KEY (user_id) REFERENCES users(id),
  INDEX idx_user_alerts (user_id, is_read, created_at DESC)
);
```

## API Endpoints

```typescript
// Scanner endpoints
POST   /api/discovery/people-scan      // Run people search
POST   /api/discovery/breach-check      // Check for breaches
POST   /api/discovery/screenshot        // Capture + OCR page
POST   /api/discovery/fingerprint       // Add fingerprint to track

// Results
GET    /api/discovery/profiles           // List discovered profiles
GET    /api/discovery/profiles/:id      // Get profile details
GET    /api/discovery/breaches          // List breach history
GET    /api/discovery/fingerprints      // List tracked fingerprints

// Alerts
GET    /api/discovery/alerts            // List alerts
POST   /api/discovery/alerts/:id/read   // Mark as read
POST   /api/discovery/alerts/:id/resolve // Mark as resolved

// Scheduled
POST   /api/discovery/schedule          // Schedule recurring scan
GET    /api/discovery/schedule          // Get scheduled scans
DELETE /api/discovery/schedule/:id      // Cancel scheduled scan
```

## Configuration

```typescript
// config/data-discovery.ts
export const DATA_DISCOVERY_CONFIG = {
  peopleSearch: {
    sites: [
      'spokeo.com',
      'beenverified.com', 
      'truthfinder.com',
      'intelius.com',
      'whitepages.com',
      // ... 15+ sites
    ],
    rateLimitMs: 3000, // 3 second delay between requests
    maxConcurrent: 3,
    timeoutMs: 30000,
    retryAttempts: 2,
    screenshotQuality: 80,
  },
  
  breachMonitor: {
    checkIntervalHours: 24,
    alertOnNewBreach: true,
    alertOnPasswordExposure: true,
    notifyChannels: ['dashboard', 'email'],
  },
  
  ocr: {
    language: 'eng',
    confidenceThreshold: 0.7,
    preprocessing: {
      grayscale: true,
      threshold: 0.85,
      deskew: true,
    },
  },
  
  fingerprint: {
    patterns: FINGERPRINT_PATTERNS,
    alertOnNewMatch: true,
    hashAlgorithm: 'sha256',
  },
  
  scheduling: {
    defaultPeopleSearchInterval: 7 * 24 * 60 * 60 * 1000, // weekly
    defaultBreachCheckInterval: 24 * 60 * 60 * 1000, // daily
    maxConcurrentScans: 2,
  },
};
```

## Dependencies

```json
{
  "dependencies": {
    "playwright": "^1.40.0",
    "tesseract.js": "^5.0.0",
    "puppeteer": "^21.0.0",
    "axios": "^1.6.0",
    "cheerio": "^1.0.0",
    "nodeScheduled": "^1.3.0"
  }
}
```

## Security Considerations

1. **Rate Limiting:** Prevent ban from target sites
2. **User-Agent Rotation:** Avoid detection
3. **Proxy Support:** Rotate IPs for large scans
4. **Data Encryption:** All PII encrypted at rest
5. **Audit Logging:** Track all discovery actions
6. **Legal Compliance:** Respect robots.txt and TOS

## Error Handling

```typescript
// Error types
enum DiscoveryErrorType {
  RATE_LIMITED = 'rate_limited',
  SITE_BLOCKED = 'site_blocked',
  CAPTCHA_REQUIRED = 'captcha_required',
  NOT_FOUND = 'not_found',
  TIMEOUT = 'timeout',
  PARSE_ERROR = 'parse_error',
}

// Retry logic with exponential backoff
async function withRetry<T>(
  fn: () => Promise<T>,
  options: { maxAttempts: number; backoffMs: number }
): Promise<T> {
  for (let attempt = 1; attempt <= options.maxAttempts; attempt++) {
    try {
      return await fn();
    } catch (error) {
      if (attempt === options.maxAttempts) throw error;
      await sleep(options.backoffMs * Math.pow(2, attempt - 1));
    }
  }
  throw new Error('Unreachable');
}
```

## Performance Targets

| Operation | Target | Max |
|-----------|--------|-----|
| Single site scan | 3-5s | 30s |
| Full people search (15 sites) | 45-75s | 5min |
| Screenshot capture | 1-2s | 10s |
| OCR processing | 2-3s | 15s |
| Breach check (API) | 500ms | 2s |
| Fingerprint scan | 100ms | 1s |

## Future Enhancements

1. **AI-powered extraction** - Use LLM for unstructured data parsing
2. **Distributed scanning** - Multiple agents coordinating
3. **Machine learning** - Predict likely data broker appearances
4. **Dark web monitoring** - Credential monitoring
5. **Family tracking** - Monitor dependents' data exposure

-- Argus Security Intelligence Platform — Initial MySQL Schema
-- Creates: findings, alerts, alert_dedup tables with indexes

CREATE TABLE IF NOT EXISTS findings (
  id VARCHAR(36) PRIMARY KEY,
  cve_id VARCHAR(20) UNIQUE NOT NULL,
  title VARCHAR(500) NOT NULL,
  severity ENUM('CRITICAL','HIGH','MEDIUM','LOW','INFO') NOT NULL,
  cvss_score DECIMAL(3,1) NULL,
  cvss_vector VARCHAR(200) NULL,
  cwe_id VARCHAR(20) NULL,
  description TEXT NULL,
  source ENUM('NVD','GHSA','OSV','CISA_KEV','COMMUNITY') NOT NULL,
  references JSON NULL,
  tags JSON NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  enriched_at TIMESTAMP NULL,
  enrichment_data JSON NULL COMMENT 'Cached enrichment from LiteLLM',
  enrichment_attempts INT DEFAULT 0 COMMENT 'Number of enrichment retry attempts',
  INDEX idx_severity (severity),
  INDEX idx_source (source),
  INDEX idx_created_at (created_at),
  INDEX idx_cve_id (cve_id),
  FULLTEXT idx_title_desc (title, description)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS alerts (
  id VARCHAR(36) PRIMARY KEY,
  finding_id VARCHAR(36) NOT NULL,
  channel ENUM('telegram','email') NOT NULL,
  status ENUM('sent','failed','pending') DEFAULT 'pending',
  error TEXT NULL,
  sent_at TIMESTAMP NULL,
  created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
  FOREIGN KEY (finding_id) REFERENCES findings(id) ON DELETE CASCADE,
  INDEX idx_finding_channel (finding_id, channel),
  INDEX idx_status (status),
  INDEX idx_sent_at (sent_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

CREATE TABLE IF NOT EXISTS alert_dedup (
  cve_id VARCHAR(20) PRIMARY KEY,
  severity ENUM('CRITICAL','HIGH','MEDIUM','LOW','INFO') NOT NULL,
  last_alerted_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  INDEX idx_last_alerted (last_alerted_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

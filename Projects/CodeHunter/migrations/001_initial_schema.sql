-- CodeHunter MySQL Migrations
-- Phase 1: Canonical Finding Schema + Core Tables
-- Run in order: 001 → 002 → 003 → 004 → 005

-- Migration 001: users table
CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(36) PRIMARY KEY,
    api_key_hash VARCHAR(64) NOT NULL UNIQUE,
    email VARCHAR(255) UNIQUE,
    tier ENUM('free', 'paid') DEFAULT 'free',
    rate_limit_hourly INT DEFAULT 100,
    findings_count INT DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_api_key_hash (api_key_hash),
    INDEX idx_email (email)
);

-- Migration 002: findings table (canonical schema)
CREATE TABLE IF NOT EXISTS findings (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36),
    scanner_source ENUM('semgrep', 'bandit', 'trivy', 'gitleaks', 'gosec', 'grype', 'nuclei', 'community') NOT NULL,
    raw_output JSON,
    -- Canonical fields
    title VARCHAR(500) NOT NULL,
    severity ENUM('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO') NOT NULL,
    cvss_score DECIMAL(3,1),
    cvss_vector VARCHAR(100),
    cwe_id VARCHAR(20),
    cve_id VARCHAR(20),
    language VARCHAR(50),
    framework VARCHAR(100),
    file_path VARCHAR(1000),
    line_start INT,
    line_end INT,
    snippet TEXT,
    description TEXT,
    impact TEXT,
    remediation TEXT,
    request_payload TEXT,
    response_payload TEXT,
    poc_url TEXT,
    confidence ENUM('HIGH', 'MEDIUM', 'LOW') DEFAULT 'MEDIUM',
    is_verified BOOLEAN DEFAULT FALSE,
    is_false_positive BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
    INDEX idx_cwe_id (cwe_id),
    INDEX idx_cve_id (cve_id),
    INDEX idx_severity (severity),
    INDEX idx_scanner (scanner_source),
    INDEX idx_language (language),
    FULLTEXT INDEX idx_fulltext (title, description, snippet)
);

-- Migration 003: community_findings table
CREATE TABLE IF NOT EXISTS community_findings (
    id VARCHAR(36) PRIMARY KEY,
    contributor_id VARCHAR(36),
    title VARCHAR(500) NOT NULL,
    message TEXT,
    snippet TEXT,
    cwe_id VARCHAR(20),
    language VARCHAR(50),
    framework VARCHAR(100),
    severity ENUM('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'),
    cvss_score DECIMAL(3,1),
    trust_score DECIMAL(3,2) DEFAULT 0.00,
    trust_status ENUM('pending', 'verified', 'rejected', 'flagged') DEFAULT 'pending',
    verifications_count INT DEFAULT 0,
    llm_plausibility_check TEXT,
    anomaly_flags INT DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_trust_score (trust_score),
    INDEX idx_trust_status (trust_status),
    INDEX idx_cwe (cwe_id),
    INDEX idx_language (language)
);

-- Migration 004: trust_scores table
CREATE TABLE IF NOT EXISTS trust_scores (
    id VARCHAR(36) PRIMARY KEY,
    contributor_id VARCHAR(36) NOT NULL,
    finding_id VARCHAR(36),
    auto_score DECIMAL(3,2) DEFAULT 0.00,
    llm_score DECIMAL(3,2) DEFAULT 0.00,
    final_score DECIMAL(3,2) DEFAULT 0.00,
    cross_ref_matches INT DEFAULT 0,
    anomaly_detected BOOLEAN DEFAULT FALSE,
    llm_flags TEXT,
    decided_at TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_contributor (contributor_id),
    INDEX idx_finding (finding_id)
);

-- Migration 005: review_queue table
CREATE TABLE IF NOT EXISTS review_queue (
    id VARCHAR(36) PRIMARY KEY,
    finding_id VARCHAR(36) NOT NULL,
    contributor_id VARCHAR(36) NOT NULL,
    queue_position INT,
    status ENUM('queued', 'reviewing', 'approved', 'rejected') DEFAULT 'queued',
    reviewer_notes TEXT,
    reviewed_by VARCHAR(36),
    reviewed_at TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_contributor (contributor_id),
    INDEX idx_status (status),
    INDEX idx_queue_position (queue_position)
);

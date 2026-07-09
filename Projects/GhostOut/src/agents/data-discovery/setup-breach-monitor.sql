-- Breach Monitor Database Schema
-- Part of Privacy Guardian Agent

CREATE DATABASE IF NOT EXISTS privacy_guardian;
USE privacy_guardian;

-- Monitored Emails Table
CREATE TABLE IF NOT EXISTS monitored_emails (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    email VARCHAR(255) NOT NULL,
    check_interval ENUM('daily', 'weekly', 'monthly') DEFAULT 'daily',
    last_checked TIMESTAMP NULL,
    last_breach_count INT DEFAULT 0,
    alert_on_breach BOOLEAN DEFAULT TRUE,
    alert_on_paste BOOLEAN DEFAULT FALSE,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    UNIQUE KEY unique_user_email (user_id, email),
    INDEX idx_active_check (is_active, check_interval, last_checked)
) ENGINE=InnoDB;

-- Breach Alerts Table
CREATE TABLE IF NOT EXISTS breach_alerts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    email VARCHAR(255) NOT NULL,
    breach_name VARCHAR(255) NOT NULL,
    breach_domain VARCHAR(255),
    breach_date DATE,
    data_exposed JSON,
    severity ENUM('low', 'medium', 'high', 'critical') NOT NULL,
    pwn_count BIGINT DEFAULT 0,
    is_read BOOLEAN DEFAULT FALSE,
    is_resolved BOOLEAN DEFAULT FALSE,
    resolved_at TIMESTAMP NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_user_unread (user_id, is_read),
    INDEX idx_user_severity (user_id, severity),
    INDEX idx_created (created_at)
) ENGINE=InnoDB;

-- Paste Alerts Table
CREATE TABLE IF NOT EXISTS paste_alerts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    email VARCHAR(255) NOT NULL,
    paste_id VARCHAR(255) NOT NULL,
    paste_source VARCHAR(100),
    paste_title VARCHAR(255),
    paste_date DATE,
    email_count INT DEFAULT 0,
    is_read BOOLEAN DEFAULT FALSE,
    is_resolved BOOLEAN DEFAULT FALSE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY unique_paste (user_id, paste_id),
    INDEX idx_user_unread (user_id, is_read)
) ENGINE=InnoDB;

-- Alert Preferences Table
CREATE TABLE IF NOT EXISTS alert_preferences (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL UNIQUE,
    severity_threshold ENUM('low', 'medium', 'high', 'critical') DEFAULT 'medium',
    notify_new_breach BOOLEAN DEFAULT TRUE,
    notify_paste BOOLEAN DEFAULT FALSE,
    daily_digest BOOLEAN DEFAULT TRUE,
    weekly_report BOOLEAN DEFAULT TRUE,
    quiet_hours_start TIME NULL,
    quiet_hours_end TIME NULL,
    timezone VARCHAR(50) DEFAULT 'America/Los_Angeles',
    email_channel_enabled BOOLEAN DEFAULT TRUE,
    sms_channel_enabled BOOLEAN DEFAULT FALSE,
    push_channel_enabled BOOLEAN DEFAULT TRUE,
    webhook_enabled BOOLEAN DEFAULT FALSE,
    webhook_url VARCHAR(500),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- Breach History Table (for tracking all known breaches)
CREATE TABLE IF NOT EXISTS breach_history (
    id INT AUTO_INCREMENT PRIMARY KEY,
    breach_name VARCHAR(255) NOT NULL UNIQUE,
    breach_domain VARCHAR(255),
    breach_date DATE,
    added_date DATE,
    pwn_count BIGINT DEFAULT 0,
    description TEXT,
    data_classes JSON,
    is_verified BOOLEAN DEFAULT FALSE,
    is_sensitive BOOLEAN DEFAULT FALSE,
    is_malware BOOLEAN DEFAULT FALSE,
    last_seen TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_breach_date (breach_date),
    INDEX idx_pwn_count (pwn_count DESC)
) ENGINE=InnoDB;

-- Breach Check Log (audit trail)
CREATE TABLE IF NOT EXISTS breach_check_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    email VARCHAR(255) NOT NULL,
    breaches_found INT DEFAULT 0,
    pastes_found INT DEFAULT 0,
    risk_level ENUM('low', 'medium', 'high', 'critical'),
    checked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_user_check_time (user_id, checked_at)
) ENGINE=InnoDB;

-- Insert default alert preferences for user 1
INSERT INTO alert_preferences (user_id, severity_threshold, timezone) 
VALUES (1, 'medium', 'America/Los_Angeles')
ON DUPLICATE KEY UPDATE updated_at = CURRENT_TIMESTAMP;

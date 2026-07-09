-- ============================================
-- MULTI-USER SCHEMA EXTENSIONS
-- Add these to support friends & family
-- ============================================

USE privacy_guardian;

-- ============================================
-- USERS TABLE
-- Each person using the service
-- ============================================
CREATE TABLE users (
    id INT AUTO_INCREMENT PRIMARY KEY,
    
    -- Basic Info
    email VARCHAR(255) NOT NULL UNIQUE,
    full_name VARCHAR(255) NOT NULL,
    
    -- Authentication (simple token-based for family/friends)
    access_token VARCHAR(64) NOT NULL UNIQUE,
    token_expires_at TIMESTAMP NULL,
    
    -- Admin flag (you are the admin)
    is_admin BOOLEAN DEFAULT FALSE,
    
    -- Status
    is_active BOOLEAN DEFAULT TRUE,
    onboarding_completed BOOLEAN DEFAULT FALSE,
    
    -- Timestamps
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    last_login_at TIMESTAMP NULL,
    
    INDEX idx_token (access_token),
    INDEX idx_email (email),
    INDEX idx_active (is_active)
) ENGINE=InnoDB;

-- ============================================
-- USER PROFILES TABLE
-- Personal information for each user
-- ============================================
CREATE TABLE user_profiles (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    
    -- Personal Information
    full_name VARCHAR(255) NOT NULL,
    current_address TEXT,
    previous_addresses JSON,
    email VARCHAR(255) NOT NULL,
    phone VARCHAR(50),
    dob DATE,
    
    -- Location
    city VARCHAR(100),
    state VARCHAR(50),
    zip VARCHAR(20),
    country VARCHAR(50) DEFAULT 'US',
    
    -- Legal
    jurisdiction VARCHAR(50) DEFAULT 'US-CA',
    request_basis VARCHAR(100) DEFAULT 'CCPA/CPRA',
    
    -- Notification
    notify_email VARCHAR(255),
    
    -- Profile hash for change detection
    profile_hash VARCHAR(64),
    
    -- Timestamps
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY unique_user_profile (user_id),
    
    INDEX idx_jurisdiction (jurisdiction)
) ENGINE=InnoDB;

-- ============================================
-- USER SMTP CONFIGURATIONS
-- Each user can have their own SMTP settings
-- ============================================
CREATE TABLE user_smtp_configs (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    
    -- SMTP Settings
    smtp_host VARCHAR(255) NOT NULL,
    smtp_port INT DEFAULT 587,
    smtp_user VARCHAR(255) NOT NULL,
    smtp_pass_encrypted TEXT NOT NULL, -- Encrypted password
    smtp_secure BOOLEAN DEFAULT FALSE,
    
    -- Display name for emails
    from_name VARCHAR(255),
    from_email VARCHAR(255),
    
    -- Status
    is_verified BOOLEAN DEFAULT FALSE,
    is_default BOOLEAN DEFAULT FALSE,
    last_tested_at TIMESTAMP NULL,
    test_status ENUM('pending', 'success', 'failed') DEFAULT 'pending',
    test_error TEXT,
    
    -- Timestamps
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    
    INDEX idx_user_default (user_id, is_default),
    INDEX idx_verified (is_verified)
) ENGINE=InnoDB;

-- ============================================
-- UPDATE EXISTING TABLES FOR MULTI-USER
-- ============================================

-- Add user_id to deletion_requests
ALTER TABLE deletion_requests 
ADD COLUMN user_id INT NULL AFTER id,
ADD FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
ADD INDEX idx_user_requests (user_id, status);

-- Add user_id to run_history
ALTER TABLE run_history 
ADD COLUMN user_id INT NULL AFTER id,
ADD FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
ADD INDEX idx_user_runs (user_id, started_at);

-- Add user_id to audit_log
ALTER TABLE audit_log 
ADD COLUMN user_id INT NULL AFTER id,
ADD FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE SET NULL,
ADD INDEX idx_user_audit (user_id, created_at);

-- ============================================
-- INVITATIONS TABLE
-- For inviting friends/family
-- ============================================
CREATE TABLE invitations (
    id INT AUTO_INCREMENT PRIMARY KEY,
    invited_by INT NOT NULL,
    
    -- Invite details
    invite_email VARCHAR(255) NOT NULL,
    invite_token VARCHAR(64) NOT NULL UNIQUE,
    
    -- Status
    status ENUM('pending', 'accepted', 'expired') DEFAULT 'pending',
    expires_at TIMESTAMP NOT NULL,
    accepted_at TIMESTAMP NULL,
    
    -- Timestamps
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    FOREIGN KEY (invited_by) REFERENCES users(id) ON DELETE CASCADE,
    
    INDEX idx_token (invite_token),
    INDEX idx_status (status)
) ENGINE=InnoDB;

-- ============================================
-- USER DASHBOARD PREFERENCES
-- ============================================
CREATE TABLE user_preferences (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    
    -- Notification preferences
    email_daily_summary BOOLEAN DEFAULT TRUE,
    email_weekly_report BOOLEAN DEFAULT TRUE,
    email_alert_overdue BOOLEAN DEFAULT TRUE,
    email_alert_new_broker BOOLEAN DEFAULT TRUE,
    
    -- Dashboard preferences
    default_view ENUM('overview', 'brokers', 'pending', 'history') DEFAULT 'overview',
    
    -- Privacy settings
    share_analytics BOOLEAN DEFAULT FALSE,
    
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY unique_user_prefs (user_id)
) ENGINE=InnoDB;

-- ============================================
-- VIEWS FOR MULTI-USER REPORTING
-- ============================================

-- User dashboard stats
CREATE VIEW v_user_dashboard_stats AS
SELECT 
    u.id as user_id,
    u.email,
    u.full_name,
    u.is_active,
    u.onboarding_completed,
    
    -- Broker counts
    (SELECT COUNT(DISTINCT dr.broker_id) 
     FROM deletion_requests dr 
     WHERE dr.user_id = u.id) as brokers_contacted,
    
    (SELECT COUNT(DISTINCT dr.broker_id) 
     FROM deletion_requests dr 
     WHERE dr.user_id = u.id 
     AND dr.status = 'completed') as brokers_completed,
    
    -- Request stats (last 30 days)
    (SELECT COUNT(*) 
     FROM deletion_requests dr 
     WHERE dr.user_id = u.id 
     AND dr.created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) as requests_this_month,
    
    (SELECT COUNT(*) 
     FROM deletion_requests dr 
     WHERE dr.user_id = u.id 
     AND dr.status = 'completed'
     AND dr.completed_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) as completed_this_month,
    
    -- Pending responses
    (SELECT COUNT(*) 
     FROM deletion_requests dr 
     WHERE dr.user_id = u.id 
     AND dr.status IN ('sent', 'pending_response')
     AND dr.response_received = FALSE) as pending_responses,
    
    -- SMTP status
    (SELECT COUNT(*) 
     FROM user_smtp_configs smtp 
     WHERE smtp.user_id = u.id 
     AND smtp.is_verified = TRUE) as smtp_configs_active

FROM users u
WHERE u.is_active = TRUE;

-- Admin overview
CREATE VIEW v_admin_overview AS
SELECT 
    (SELECT COUNT(*) FROM users WHERE is_active = TRUE) as total_users,
    (SELECT COUNT(*) FROM users WHERE is_active = TRUE AND onboarding_completed = TRUE) as active_users,
    (SELECT COUNT(*) FROM users WHERE is_active = TRUE AND onboarding_completed = FALSE) as pending_onboarding,
    (SELECT COUNT(*) FROM deletion_requests WHERE created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) as total_requests_this_month,
    (SELECT COUNT(*) FROM deletion_requests WHERE status = 'completed' AND completed_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) as total_completed_this_month;

-- ============================================
-- SEED ADMIN USER (You)
-- ============================================

-- Generate random token for admin
SET @admin_token = SUBSTRING(MD5(RAND()), 1, 32);

INSERT INTO users (email, full_name, access_token, is_admin, is_active, onboarding_completed) VALUES
('admin@privacyguardian.local', 'System Administrator', @admin_token, TRUE, TRUE, TRUE);

SET @admin_id = LAST_INSERT_ID();

INSERT INTO user_profiles (user_id, full_name, email, jurisdiction, notify_email) VALUES
(@admin_id, 'System Administrator', 'admin@privacyguardian.local', 'US-CA', 'admin@privacyguardian.local');

INSERT INTO user_preferences (user_id) VALUES (@admin_id);

-- Show the admin token
SELECT 
    'ADMIN CREATED' as message,
    email,
    access_token as admin_api_token,
    'Save this token - you will need it to invite users' as note
FROM users WHERE is_admin = TRUE;

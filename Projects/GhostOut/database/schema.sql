-- Privacy Guardian Database Schema
-- MySQL 8.0+ compatible

CREATE DATABASE IF NOT EXISTS privacy_guardian 
  CHARACTER SET utf8mb4 
  COLLATE utf8mb4_unicode_ci;

USE privacy_guardian;

-- ============================================
-- BROKERS TABLE
-- Catalog of known data brokers
-- ============================================
CREATE TABLE brokers (
    id INT AUTO_INCREMENT PRIMARY KEY,
    broker_name VARCHAR(255) NOT NULL,
    canonical_domain VARCHAR(255) NOT NULL UNIQUE,
    aliases JSON,
    
    -- Opt-out method details
    optout_method ENUM('email', 'web_form', 'api', 'postal', 'phone', 'manual', 'unknown') NOT NULL DEFAULT 'unknown',
    optout_url VARCHAR(1000),
    optout_email VARCHAR(255),
    optout_phone VARCHAR(50),
    optout_postal_address TEXT,
    
    -- Automation flags
    requires_verification BOOLEAN DEFAULT FALSE,
    requires_captcha BOOLEAN DEFAULT FALSE,
    average_response_days INT,
    
    -- Metadata
    notes TEXT,
    sources JSON,
    confidence DECIMAL(3,2) DEFAULT 0.0,
    
    -- Status tracking
    is_active BOOLEAN DEFAULT TRUE,
    priority ENUM('low', 'medium', 'high', 'critical') DEFAULT 'medium',
    
    -- Timestamps
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    last_discovered_at TIMESTAMP NULL,
    last_contacted_at TIMESTAMP NULL,
    
    -- Indexes
    INDEX idx_active_method (is_active, optout_method),
    INDEX idx_priority (priority),
    INDEX idx_domain (canonical_domain),
    INDEX idx_discovered (last_discovered_at)
) ENGINE=InnoDB;

-- ============================================
-- DELETION REQUESTS TABLE
-- Log of all opt-out requests sent
-- ============================================
CREATE TABLE deletion_requests (
    id INT AUTO_INCREMENT PRIMARY KEY,
    run_id VARCHAR(50) NOT NULL,
    
    -- Broker reference
    broker_id INT,
    broker_domain VARCHAR(255) NOT NULL,
    broker_name VARCHAR(255),
    
    -- Request details
    method ENUM('email', 'web_form', 'api', 'postal', 'phone', 'manual') NOT NULL,
    request_data JSON,
    
    -- Status tracking
    status ENUM('queued', 'sent', 'completed', 'failed', 'manual_required', 'pending_response', 'verified', 'rejected') DEFAULT 'queued',
    attempt INT DEFAULT 1,
    max_attempts INT DEFAULT 3,
    
    -- Response tracking
    response_received BOOLEAN DEFAULT FALSE,
    response_data JSON,
    response_snapshot TEXT,
    
    -- Timestamps
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    queued_at TIMESTAMP NULL,
    sent_at TIMESTAMP NULL,
    completed_at TIMESTAMP NULL,
    last_attempt_at TIMESTAMP NULL,
    
    -- Foreign key
    FOREIGN KEY (broker_id) REFERENCES brokers(id) ON DELETE SET NULL,
    
    -- Indexes
    INDEX idx_run_status (run_id, status),
    INDEX idx_broker_status (broker_id, status),
    INDEX idx_domain_method (broker_domain, method),
    INDEX idx_created (created_at),
    INDEX idx_status_response (status, response_received)
) ENGINE=InnoDB;

-- ============================================
-- RUN HISTORY TABLE
-- Audit trail of workflow executions
-- ============================================
CREATE TABLE run_history (
    id INT AUTO_INCREMENT PRIMARY KEY,
    run_id VARCHAR(50) NOT NULL UNIQUE,
    
    -- Run context
    jurisdiction VARCHAR(50),
    request_basis VARCHAR(100),
    profile_hash VARCHAR(64),
    
    -- Statistics
    brokers_discovered INT DEFAULT 0,
    brokers_new INT DEFAULT 0,
    brokers_updated INT DEFAULT 0,
    requests_sent INT DEFAULT 0,
    requests_failed INT DEFAULT 0,
    requests_manual INT DEFAULT 0,
    
    -- Status
    status ENUM('running', 'completed', 'failed', 'partial') DEFAULT 'running',
    error_message TEXT,
    
    -- Timestamps
    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP NULL,
    
    -- Indexes
    INDEX idx_status_time (status, started_at),
    INDEX idx_run_id (run_id)
) ENGINE=InnoDB;

-- ============================================
-- AUDIT LOG TABLE
-- Detailed action logging
-- ============================================
CREATE TABLE audit_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    run_id VARCHAR(50) NOT NULL,
    broker_id INT,
    
    action VARCHAR(100) NOT NULL,
    status VARCHAR(50),
    details JSON,
    
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    FOREIGN KEY (broker_id) REFERENCES brokers(id) ON DELETE SET NULL,
    
    INDEX idx_run_action (run_id, action),
    INDEX idx_created (created_at)
) ENGINE=InnoDB;

-- ============================================
-- BROKER RESPONSES TABLE
-- Track responses from data brokers
-- ============================================
CREATE TABLE broker_responses (
    id INT AUTO_INCREMENT PRIMARY KEY,
    request_id INT NOT NULL,
    
    response_type ENUM('confirmation', 'verification_required', 'denied', 'clarification', 'automated', 'unknown'),
    response_content TEXT,
    response_source ENUM('email', 'web', 'phone', 'postal'),
    
    -- Verification tracking
    verification_sent BOOLEAN DEFAULT FALSE,
    verification_completed BOOLEAN DEFAULT FALSE,
    
    -- Timestamps
    received_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    processed_at TIMESTAMP NULL,
    
    FOREIGN KEY (request_id) REFERENCES deletion_requests(id) ON DELETE CASCADE,
    
    INDEX idx_request (request_id),
    INDEX idx_received (received_at)
) ENGINE=InnoDB;

-- ============================================
-- VIEWS FOR REPORTING
-- ============================================

-- Active brokers summary
CREATE VIEW v_active_brokers_summary AS
SELECT 
    b.id,
    b.broker_name,
    b.canonical_domain,
    b.optout_method,
    b.requires_captcha,
    b.requires_verification,
    b.is_active,
    COUNT(dr.id) as total_requests,
    SUM(CASE WHEN dr.status = 'completed' THEN 1 ELSE 0 END) as successful_requests,
    MAX(dr.sent_at) as last_contacted
FROM brokers b
LEFT JOIN deletion_requests dr ON b.id = dr.broker_id
WHERE b.is_active = TRUE
GROUP BY b.id;

-- Monthly statistics
CREATE VIEW v_monthly_stats AS
SELECT 
    DATE_FORMAT(started_at, '%Y-%m') as month,
    COUNT(*) as total_runs,
    SUM(brokers_discovered) as total_discovered,
    SUM(requests_sent) as total_sent,
    SUM(requests_failed) as total_failed,
    SUM(requests_manual) as total_manual,
    AVG(TIMESTAMPDIFF(MINUTE, started_at, completed_at)) as avg_duration_minutes
FROM run_history
WHERE status = 'completed'
GROUP BY DATE_FORMAT(started_at, '%Y-%m')
ORDER BY month DESC;

-- Pending responses
CREATE VIEW v_pending_responses AS
SELECT 
    dr.id,
    dr.run_id,
    dr.broker_name,
    dr.broker_domain,
    dr.method,
    dr.sent_at,
    dr.status,
    DATEDIFF(CURRENT_TIMESTAMP, dr.sent_at) as days_since_sent,
    b.average_response_days
FROM deletion_requests dr
JOIN brokers b ON dr.broker_id = b.id
WHERE dr.status IN ('sent', 'pending_response')
  AND dr.response_received = FALSE;

-- ============================================
-- STORED PROCEDURES
-- ============================================

DELIMITER //

-- Get dashboard summary
CREATE PROCEDURE sp_get_dashboard_summary()
BEGIN
    SELECT 
        (SELECT COUNT(*) FROM brokers WHERE is_active = TRUE) as active_brokers,
        (SELECT COUNT(*) FROM brokers WHERE is_active = TRUE AND optout_method = 'email') as email_automatable,
        (SELECT COUNT(*) FROM deletion_requests WHERE status = 'sent' AND sent_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) as requests_this_month,
        (SELECT COUNT(*) FROM deletion_requests WHERE status = 'completed' AND completed_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) as completed_this_month,
        (SELECT COUNT(*) FROM broker_responses WHERE received_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) as responses_this_month;
END //

-- Get brokers requiring attention
CREATE PROCEDURE sp_get_brokers_requiring_attention()
BEGIN
    SELECT 
        dr.broker_name,
        dr.broker_domain,
        dr.method,
        dr.sent_at,
        DATEDIFF(CURRENT_TIMESTAMP, dr.sent_at) as days_waiting,
        b.average_response_days,
        CASE 
            WHEN DATEDIFF(CURRENT_TIMESTAMP, dr.sent_at) > COALESCE(b.average_response_days * 2, 45) THEN 'OVERDUE'
            WHEN DATEDIFF(CURRENT_TIMESTAMP, dr.sent_at) > COALESCE(b.average_response_days, 30) THEN 'DUE'
            ELSE 'PENDING'
        END as urgency
    FROM deletion_requests dr
    JOIN brokers b ON dr.broker_id = b.id
    WHERE dr.status IN ('sent', 'pending_response')
      AND dr.response_received = FALSE
    ORDER BY days_waiting DESC;
END //

DELIMITER ;

-- ============================================
-- USER SETTINGS TABLE
-- Configuration and preferences per user
-- ============================================
CREATE TABLE user_settings (
    user_id INT PRIMARY KEY,
    
    -- Data Retention
    retention_requests_days INT DEFAULT 2555,  -- 7 years (legal)
    retention_logs_days INT DEFAULT 1095,    -- 3 years
    retention_audit_days INT DEFAULT 2555,   -- 7 years
    auto_delete_after_days INT DEFAULT NULL, -- NULL = never
    
    -- UI Preferences
    dark_mode BOOLEAN DEFAULT TRUE,
    language VARCHAR(10) DEFAULT 'en-US',
    timezone VARCHAR(50) DEFAULT 'America/Los_Angeles',
    compact_mode BOOLEAN DEFAULT FALSE,
    
    -- Notifications
    email_notifications BOOLEAN DEFAULT TRUE,
    notify_broker_response BOOLEAN DEFAULT TRUE,
    notify_new_broker_discovered BOOLEAN DEFAULT TRUE,
    notify_weekly_summary BOOLEAN DEFAULT TRUE,
    notify_cost_alerts BOOLEAN DEFAULT TRUE,
    cost_alert_threshold DECIMAL(10,2) DEFAULT 10.00,
    
    -- Keyboard Shortcuts
    keyboard_shortcuts_enabled BOOLEAN DEFAULT TRUE,
    
    -- Timestamps
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

-- ============================================
-- AUDIT CHECKSUMS TABLE
-- Tamper-proof audit logging with SHA-256
-- ============================================
CREATE TABLE audit_checksums (
    id INT AUTO_INCREMENT PRIMARY KEY,
    
    -- Reference
    audit_log_id INT,
    table_name VARCHAR(100) NOT NULL,
    record_id INT NOT NULL,
    
    -- Checksum data
    data_hash VARCHAR(64) NOT NULL,  -- SHA-256 of record data
    previous_hash VARCHAR(64),       -- For chain validation
    
    -- Verification
    verified_at TIMESTAMP NULL,
    verification_status ENUM('valid', 'tampered', 'orphaned') DEFAULT NULL,
    
    -- Tamper evidence
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    INDEX idx_audit_chain (table_name, record_id, created_at),
    INDEX idx_verification (verification_status)
) ENGINE=InnoDB;

-- ============================================
-- NOTIFICATIONS TABLE
-- User notification queue and history
-- ============================================
CREATE TABLE notifications (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    
    -- Notification content
    type ENUM('broker_response', 'new_broker', 'weekly_summary', 'cost_alert', 'system', 'reminder') NOT NULL,
    title VARCHAR(255) NOT NULL,
    message TEXT NOT NULL,
    
    -- Related data
    broker_id INT NULL,
    request_id INT NULL,
    related_data JSON,
    
    -- Status
    is_read BOOLEAN DEFAULT FALSE,
    is_sent BOOLEAN DEFAULT FALSE,
    sent_at TIMESTAMP NULL,
    read_at TIMESTAMP NULL,
    
    -- Delivery
    channels JSON DEFAULT '["dashboard"]',  -- dashboard, email, sms
    email_sent BOOLEAN DEFAULT FALSE,
    
    -- Expiration
    expires_at TIMESTAMP DEFAULT (CURRENT_TIMESTAMP + INTERVAL 30 DAY),
    
    -- Timestamps
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (broker_id) REFERENCES brokers(id) ON DELETE SET NULL,
    FOREIGN KEY (request_id) REFERENCES deletion_requests(id) ON DELETE SET NULL,
    
    INDEX idx_user_unread (user_id, is_read, created_at DESC),
    INDEX idx_expiration (expires_at)
) ENGINE=InnoDB;

-- ============================================
-- HEALTH CHECKS TABLE
-- Service monitoring and uptime tracking
-- ============================================
CREATE TABLE health_checks (
    id INT AUTO_INCREMENT PRIMARY KEY,
    
    -- Service identification
    service_name VARCHAR(100) NOT NULL,
    service_type ENUM('database', 'dashboard_api', 'dashboard_web', 'n8n', 'automation', 'smtp', 'external_api') NOT NULL,
    
    -- Check details
    check_type VARCHAR(50) NOT NULL,  -- connectivity, functionality, performance
    endpoint VARCHAR(500),
    
    -- Results
    status ENUM('healthy', 'degraded', 'unhealthy', 'unknown') DEFAULT 'unknown',
    response_time_ms INT,
    http_status_code INT,
    
    -- Error tracking
    error_message TEXT,
    error_count INT DEFAULT 0,
    last_error_at TIMESTAMP NULL,
    
    -- Metadata
    metadata JSON,
    
    -- Timestamps
    checked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    INDEX idx_service_time (service_name, checked_at DESC),
    INDEX idx_status (status)
) ENGINE=InnoDB;

-- ============================================
-- COST TRACKING TABLE
-- n8n execution costs per user
-- ============================================
CREATE TABLE cost_tracking (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    run_id VARCHAR(50),
    
    -- Cost details
    workflow_name VARCHAR(255) NOT NULL,
    node_count INT,
    execution_time_ms INT,
    
    -- Cost calculation
    estimated_cost_usd DECIMAL(10,4) DEFAULT 0.0000,
    cost_breakdown JSON,  -- detailed breakdown
    
    -- Billing period
    billing_month VARCHAR(7) NOT NULL,  -- YYYY-MM
    
    -- Timestamps
    executed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    
    INDEX idx_user_month (user_id, billing_month),
    INDEX idx_billing (billing_month)
) ENGINE=InnoDB;

-- ============================================
-- GLOBAL SEARCH INDEX
-- For fast full-text search across entities
-- ============================================
CREATE TABLE search_index (
    id INT AUTO_INCREMENT PRIMARY KEY,
    entity_type ENUM('broker', 'request', 'run', 'response') NOT NULL,
    entity_id INT NOT NULL,
    
    -- Searchable content
    title VARCHAR(255),
    content TEXT,
    
    -- Metadata
    user_id INT,
    tags JSON,
    
    -- Timestamps
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    FULLTEXT INDEX ft_content (title, content),
    INDEX idx_entity (entity_type, entity_id),
    INDEX idx_user (user_id)
) ENGINE=InnoDB;

-- ============================================
-- KEYBOARD SHORTCUTS
-- User custom keybindings
-- ============================================
CREATE TABLE keyboard_shortcuts (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    
    shortcut_key VARCHAR(50) NOT NULL,
    action VARCHAR(100) NOT NULL,
    description VARCHAR(255),
    
    is_enabled BOOLEAN DEFAULT TRUE,
    
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY unique_user_shortcut (user_id, shortcut_key)
) ENGINE=InnoDB;

-- Insert default keyboard shortcuts for each user
INSERT INTO keyboard_shortcuts (user_id, shortcut_key, action, description) VALUES
(1, 'g h', 'nav_home', 'Go to Dashboard'),
(1, 'g b', 'nav_brokers', 'Go to Brokers'),
(1, 'g r', 'nav_runs', 'Go to Run History'),
(1, 'g s', 'nav_settings', 'Go to Settings'),
(1, '/', 'search', 'Global Search'),
(1, 'n n', 'new_notification', 'View Notifications'),
(1, 'd d', 'toggle_dark', 'Toggle Dark Mode'),
(1, '?', 'help', 'Show Keyboard Shortcuts'),
(1, 'r r', 'refresh', 'Refresh Data'),
(1, 'e e', 'export', 'Export Data'),
(1, 'esc', 'close', 'Close Modal/Go Back');

-- ============================================
-- INITIAL DATA - Top Data Brokers
-- ============================================

INSERT INTO brokers (broker_name, canonical_domain, optout_method, optout_url, optout_email, notes, confidence, priority) VALUES
('Acxiom', 'acxiom.com', 'web_form', 'https://www.acxiom.com/optout/', NULL, 'Major data broker. Requires online form submission.', 0.95, 'high'),
('Experian', 'experian.com', 'web_form', 'https://www.experian.com/help/opt-out.html', NULL, 'Credit bureau and data broker. Online opt-out available.', 0.95, 'high'),
('Equifax', 'equifax.com', 'web_form', 'https://www.equifax.com/personal/credit-report-services/opt-out/', NULL, 'Credit bureau. Multiple opt-out pages for different services.', 0.95, 'high'),
('TransUnion', 'transunion.com', 'web_form', 'https://www.transunion.com/credit-reports/opt-out', NULL, 'Credit bureau. Offers opt-out for marketing and data sharing.', 0.95, 'high'),
('LexisNexis', 'lexisnexis.com', 'postal', NULL, NULL, 'Requires written request via postal mail. High priority legal/data broker.', 0.90, 'critical'),
('Intelius', 'intelius.com', 'web_form', 'https://www.intelius.com/opt-out', NULL, 'People search site. Online opt-out form available.', 0.90, 'high'),
('Spokeo', 'spokeo.com', 'web_form', 'https://www.spokeo.com/opt_out/new', NULL, 'People search aggregator. Email verification required.', 0.90, 'high'),
('Whitepages', 'whitepages.com', 'web_form', 'https://support.whitepages.com/hc/en-us/articles/115010106866-How-do-I-edit-or-remove-a-personal-listing-', NULL, 'Directory service. Can suppress listings online.', 0.90, 'high'),
('BeenVerified', 'beenverified.com', 'web_form', 'https://www.beenverified.com/opt-out', NULL, 'Background check service. Online opt-out available.', 0.90, 'high'),
('TruthFinder', 'truthfinder.com', 'web_form', 'https://www.truthfinder.com/opt-out/', NULL, 'Background check service. Online form required.', 0.90, 'high'),
('Instant Checkmate', 'instantcheckmate.com', 'web_form', 'https://www.instantcheckmate.com/opt-out/', NULL, 'Background check service. Online opt-out.', 0.90, 'high'),
('PeopleFinders', 'peoplefinders.com', 'web_form', 'https://www.peoplefinders.com/opt-out', NULL, 'People search. Online opt-out form.', 0.90, 'high'),
('US Search', 'ussearch.com', 'web_form', 'https://www.ussearch.com/opt-out', NULL, 'People search. Online opt-out.', 0.90, 'high'),
('ZabaSearch', 'zabasearch.com', 'email', NULL, 'privacy@zabasearch.com', 'Send opt-out request via email.', 0.85, 'high'),
('PeekYou', 'peekyou.com', 'web_form', 'https://www.peekyou.com/about/contact/opt-out/', NULL, 'People search aggregator.', 0.85, 'high'),
('Pipl', 'pipl.com', 'email', NULL, 'privacy@pipl.com', 'Professional people search. Email opt-out.', 0.85, 'high'),
('MyLife', 'mylife.com', 'web_form', 'https://www.mylife.com/ccpa/index.htm', NULL, 'Reputation/people search site.', 0.85, 'high'),
('Radaris', 'radaris.com', 'web_form', 'https://radaris.com/page/remove', NULL, 'People search. Removal form available.', 0.85, 'high'),
('Archives.com', 'archives.com', 'email', NULL, 'support@archives.com', 'Genealogy/people search. Email opt-out.', 0.80, 'medium'),
('FamilyTreeNow', 'familytreenow.com', 'web_form', 'https://www.familytreenow.com/opt-out', NULL, 'Genealogy site with people search.', 0.80, 'medium'),
('411.com', '411.com', 'web_form', 'https://www.411.com/opt-out', NULL, 'Directory service.', 0.80, 'medium'),
('Addresses.com', 'addresses.com', 'email', NULL, 'privacy@addresses.com', 'Directory service.', 0.80, 'medium'),
('AnyWho', 'anywho.com', 'web_form', 'https://www.anywho.com/help/remove-listing', NULL, 'Directory service.', 0.80, 'medium'),
('YellowPages', 'yellowpages.com', 'web_form', 'https://support.yellowpages.com/hc/en-us/articles/115011083748-How-do-I-remove-my-listing-', NULL, 'Business/people directory.', 0.75, 'medium'),
('SuperPages', 'superpages.com', 'web_form', 'https://www.superpages.com/help/remove-listing', NULL, 'Directory service.', 0.75, 'medium'),
('Switchboard', 'switchboard.com', 'web_form', 'https://www.switchboard.com/help/remove-listing', NULL, 'Directory service.', 0.75, 'medium'),
('FastPeopleSearch', 'fastpeoplesearch.com', 'web_form', 'https://www.fastpeoplesearch.com/removal', NULL, 'People search with removal tool.', 0.85, 'high'),
('Nuwber', 'nuwber.com', 'web_form', 'https://nuwber.com/removal', NULL, 'People search. Removal page available.', 0.85, 'high'),
('TruePeopleSearch', 'truepeoplesearch.com', 'web_form', 'https://www.truepeoplesearch.com/removal', NULL, 'People search with easy removal.', 0.90, 'high'),
('ClustrMaps', 'clustrmaps.com', 'email', NULL, 'privacy@clustrmaps.com', 'Property/people search aggregator.', 0.75, 'medium'),
('NeighborWho', 'neighborwho.com', 'web_form', 'https://www.neighborwho.com/opt-out', NULL, 'Property/people search.', 0.80, 'medium'),
('Homemetry', 'homemetry.com', 'email', NULL, 'support@homemetry.com', 'Property information site.', 0.70, 'medium'),
('CoreLogic', 'corelogic.com', 'web_form', 'https://www.corelogic.com/privacy/', NULL, 'Property data and analytics.', 0.75, 'medium'),
('DataLogix', 'oracle.com', 'web_form', 'https://www.oracle.com/legal/privacy/marketing-opt-out.html', NULL, 'Now part of Oracle. Marketing data.', 0.75, 'medium'),
('Epsilon', 'epsilon.com', 'web_form', 'https://www.epsilon.com/us/privacy-policy', NULL, 'Marketing data broker.', 0.80, 'high'),
('LiveRamp', 'liveramp.com', 'web_form', 'https://liveramp.com/opt_out/', NULL, 'Marketing data broker.', 0.85, 'high'),
('Oracle Data Cloud', 'oracle.com', 'web_form', 'https://www.oracle.com/legal/privacy/marketing-opt-out.html', NULL, 'Marketing data. Part of Oracle.', 0.80, 'high'),
('Mastermind', 'mastermind.com', 'email', NULL, 'privacy@mastermind.com', 'Marketing data broker.', 0.70, 'medium'),
('TowerData', 'towerdata.com', 'web_form', 'https://www.towerdata.com/privacy', NULL, 'Email/appended data broker.', 0.70, 'medium'),
('Infogroup', 'infogroup.com', 'email', NULL, 'privacy@infogroup.com', 'Business/people data broker.', 0.75, 'medium'),
('Thomson Reuters', 'thomsonreuters.com', 'web_form', 'https://www.thomsonreuters.com/en/privacy-statement.html', NULL, 'Legal and public records.', 0.70, 'medium'),
('Westlaw', 'thomsonreuters.com', 'web_form', 'https://www.thomsonreuters.com/en/privacy-statement.html', NULL, 'Legal research (Thomson Reuters).', 0.65, 'low'),
('TLO', 'transunion.com', 'web_form', 'https://www.transunion.com/solutions/identity-protection', NULL, 'Investigative data (TransUnion).', 0.70, 'medium'),
('SkipGenie', 'skipgenie.com', 'email', NULL, 'support@skipgenie.com', 'Skip tracing service.', 0.65, 'low'),
('BatchSkipTracing', 'batchskiptracing.com', 'email', NULL, 'support@batchskiptracing.com', 'Skip tracing service.', 0.65, 'low'),
('PropStream', 'propstream.com', 'email', NULL, 'support@propstream.com', 'Real estate/investor data.', 0.65, 'low'),
('PropertyRadar', 'propertyradar.com', 'email', NULL, 'privacy@propertyradar.com', 'Property/people data.', 0.65, 'low'),
('Rehold', 'rehold.com', 'email', NULL, 'support@rehold.com', 'Property/address search.', 0.60, 'low'),
('VoterRecords', 'voterrecords.com', 'email', NULL, 'info@voterrecords.com', 'Voter registration data.', 0.70, 'medium'),
('OpenVoters', 'openvoters.com', 'email', NULL, 'privacy@openvoters.com', 'Voter data aggregator.', 0.65, 'low'),
('CheckPeople', 'checkpeople.com', 'web_form', 'https://www.checkpeople.com/opt-out', NULL, 'Background check service.', 0.85, 'high'),
('PublicRecords360', 'publicrecords360.com', 'email', NULL, 'support@publicrecords360.com', 'Public records aggregator.', 0.65, 'low'),
('USA People Search', 'usapeoplesearch.com', 'web_form', 'https://www.usapeoplesearch.com/opt-out', NULL, 'People search service.', 0.80, 'high'),
('FindPeopleSearch', 'findpeoplesearch.com', 'email', NULL, 'support@findpeoplesearch.com', 'People search aggregator.', 0.60, 'low'),
('Spytox', 'spytox.com', 'email', NULL, 'support@spytox.com', 'People search service.', 0.60, 'low'),
('CyberBackgroundChecks', 'cyberbackgroundchecks.com', 'web_form', 'https://www.cyberbackgroundchecks.com/opt-out', NULL, 'Background check service.', 0.80, 'high'),
('AdvancedBackgroundChecks', 'advancedbackgroundchecks.com', 'web_form', 'https://www.advancedbackgroundchecks.com/opt-out', NULL, 'Background check service.', 0.80, 'high'),
('IDTrue', 'idtrue.com', 'web_form', 'https://www.idtrue.com/opt-out', NULL, 'Identity/background service.', 0.75, 'medium'),
('GovWarrantSearch', 'govwarrantsearch.com', 'email', NULL, 'support@govwarrantsearch.com', 'Public records search.', 0.55, 'low'),
('PoliceArrests', 'policearrests.com', 'email', NULL, 'support@policearrests.com', 'Arrest records aggregator.', 0.55, 'low'),
('Mugshots.com', 'mugshots.com', 'web_form', 'https://www.mugshots.com/contact/', NULL, 'Mugshot aggregator.', 0.50, 'low'),
('JailBase', 'jailbase.com', 'email', NULL, 'support@jailbase.com', 'Arrest records aggregator.', 0.50, 'low'),
('ArrestFacts', 'arrestfacts.com', 'email', NULL, 'support@arrestfacts.com', 'Arrest records search.', 0.50, 'low'),
('BustedMugshots', 'bustedmugshots.com', 'web_form', 'https://bustedmugshots.com/removal', NULL, 'Mugshot removal service.', 0.55, 'low'),
('UnpublishArrest', 'unpublisharrest.com', 'email', NULL, 'support@unpublisharrest.com', 'Arrest record removal.', 0.50, 'low'),
('PublicDataCheck', 'publicdatacheck.com', 'web_form', 'https://www.publicdatacheck.com/opt-out', NULL, 'Background check service.', 0.75, 'medium'),
('SmartBackgroundChecks', 'smartbackgroundchecks.com', 'web_form', 'https://www.smartbackgroundchecks.com/opt-out', NULL, 'Background check service.', 0.80, 'high'),
('PeopleWhiz', 'peoplewhiz.com', 'web_form', 'https://www.peoplewhiz.com/opt-out', NULL, 'People search service.', 0.80, 'high'),
('PeopleLooker', 'peoplelooker.com', 'web_form', 'https://www.peoplelooker.com/opt-out', NULL, 'Background check service.', 0.80, 'high'),
('USSearch.com', 'ussearch.com', 'web_form', 'https://www.ussearch.com/opt-out', NULL, 'People search service.', 0.80, 'high'),
('Cocofinder', 'cocofinder.com', 'web_form', 'https://cocofinder.com/opt-out', NULL, 'People search service.', 0.75, 'medium'),
('PeopleFinderFree', 'peoplefinderfree.com', 'web_form', 'https://peoplefinderfree.com/opt-out', NULL, 'People search service.', 0.75, 'medium'),
('NumLooker', 'numlooker.com', 'email', NULL, 'support@numlooker.com', 'Phone lookup service.', 0.65, 'low'),
('RealPeopleSearch', 'realpeoplesearch.com', 'web_form', 'https://realpeoplesearch.com/opt-out', NULL, 'People search service.', 0.75, 'medium'),
('FindPeopleFast', 'findpeoplefast.net', 'web_form', 'https://findpeoplefast.net/opt-out', NULL, 'People search service.', 0.75, 'medium'),
('SearchPeopleFree', 'searchpeoplefree.com', 'web_form', 'https://searchpeoplefree.com/opt-out', NULL, 'People search service.', 0.75, 'medium'),
('FastBackgroundCheck', 'fastbackgroundcheck.com', 'web_form', 'https://fastbackgroundcheck.com/opt-out', NULL, 'Background check service.', 0.75, 'medium'),
('KIWI Searches', 'kiwisearches.com', 'web_form', 'https://kiwisearches.com/opt-out', NULL, 'Background check service.', 0.75, 'medium'),
('GladIKnow', 'gladiknow.com', 'web_form', 'https://gladiknow.com/opt-out', NULL, 'People search service.', 0.70, 'medium'),
('ProPeopleSearch', 'propeoplesearch.com', 'web_form', 'https://propeoplesearch.com/opt-out', NULL, 'People search service.', 0.70, 'medium'),
('NewEnglandFacts', 'newenglandfacts.com', 'email', NULL, 'support@newenglandfacts.com', 'Regional people search.', 0.60, 'low'),
('PublicRecordsNow', 'publicrecordsnow.com', 'email', NULL, 'support@publicrecordsnow.com', 'Public records search.', 0.60, 'low'),
('DexKnows', 'dexknows.com', 'web_form', 'https://www.dexknows.com/help/remove-listing', NULL, 'Business directory.', 0.65, 'low'),
('LocalStack', 'localstack.com', 'email', NULL, 'support@localstack.com', 'Local business directory.', 0.55, 'low'),
('MerchantCircle', 'merchantcircle.com', 'email', NULL, 'support@merchantcircle.com', 'Business directory.', 0.55, 'low'),
('Manta', 'manta.com', 'web_form', 'https://www.manta.com/help/remove-listing', NULL, 'Business directory.', 0.60, 'low'),
('Hotfrog', 'hotfrog.com', 'email', NULL, 'support@hotfrog.com', 'Business directory.', 0.55, 'low'),
('Citysearch', 'citysearch.com', 'email', NULL, 'support@citysearch.com', 'Local business directory.', 0.55, 'low'),
('ShowMeLocal', 'showmelocal.com', 'email', NULL, 'support@showmelocal.com', 'Business directory.', 0.55, 'low'),
('EZlocal', 'ezlocal.com', 'email', NULL, 'support@ezlocal.com', 'Business directory.', 0.55, 'low'),
('Tuugo', 'tuugo.us', 'email', NULL, 'support@tuugo.us', 'Business directory.', 0.50, 'low'),
('Cylex', 'cylex.us.com', 'email', NULL, 'support@cylex.us.com', 'Business directory.', 0.55, 'low'),
('ibegin', 'ibegin.com', 'email', NULL, 'support@ibegin.com', 'Business directory.', 0.50, 'low'),
('Tupalo', 'tupalo.com', 'email', NULL, 'support@tupalo.com', 'Business directory.', 0.50, 'low'),
('Where2Go', 'where2go.com', 'email', NULL, 'support@where2go.com', 'Business directory.', 0.50, 'low'),
('SalesSpider', 'salesspider.com', 'email', NULL, 'support@salesspider.com', 'Business directory.', 0.50, 'low'),
('Fyple', 'fyple.com', 'email', NULL, 'support@fyple.com', 'Business directory.', 0.50, 'low'),
('Yasabe', 'yasabe.com', 'email', NULL, 'support@yasabe.com', 'Business directory.', 0.50, 'low'),
('USCity.net', 'uscity.net', 'email', NULL, 'support@uscity.net', 'Business directory.', 0.50, 'low'),
('Brownbook', 'brownbook.net', 'email', NULL, 'support@brownbook.net', 'Business directory.', 0.50, 'low'),
(' BOTW', 'botw.org', 'email', NULL, 'support@botw.org', 'Business directory.', 0.45, 'low'),
('Judy\'s Book', 'judysbook.com', 'email', NULL, 'support@judysbook.com', 'Review/directory site.', 0.50, 'low'),
('ChamberofCommerce.com', 'chamberofcommerce.com', 'email', NULL, 'support@chamberofcommerce.com', 'Business directory.', 0.55, 'low'),
('Bizapedia', 'bizapedia.com', 'email', NULL, 'support@bizapedia.com', 'Business information.', 0.60, 'low'),
('Corporation Wiki', 'corporationwiki.com', 'email', NULL, 'support@corporationwiki.com', 'Business entity database.', 0.55, 'low'),
('OpenCorporates', 'opencorporates.com', 'web_form', 'https://opencorporates.com/info/privacy', NULL, 'Business entity database.', 0.60, 'low'),
('Dun & Bradstreet', 'dnb.com', 'web_form', 'https://www.dnb.com/privacy', NULL, 'Business credit/data.', 0.70, 'medium'),
('ZoomInfo', 'zoominfo.com', 'web_form', 'https://www.zoominfo.com/privacy-center', NULL, 'B2B contact database.', 0.75, 'medium'),
('DiscoverOrg', 'discoverorg.com', 'email', NULL, 'privacy@discoverorg.com', 'B2B data (now ZoomInfo).', 0.70, 'medium'),
('InsideView', 'insideview.com', 'web_form', 'https://www.insideview.com/privacy-policy/', NULL, 'B2B sales intelligence.', 0.65, 'low'),
('Data.com', 'data.com', 'email', NULL, 'privacy@data.com', 'B2B contact data (deprecated).', 0.60, 'low'),
('LinkedIn Sales Navigator', 'linkedin.com', 'web_form', 'https://www.linkedin.com/help/linkedin/ask/TS-RPP', NULL, 'Professional network.', 0.65, 'low'),
('Crunchbase', 'crunchbase.com', 'web_form', 'https://www.crunchbase.com/privacy', NULL, 'Company/people database.', 0.60, 'low'),
('Pitchbook', 'pitchbook.com', 'email', NULL, 'privacy@pitchbook.com', 'Private market data.', 0.55, 'low'),
('CB Insights', 'cbinsights.com', 'email', NULL, 'privacy@cbinsights.com', 'Market intelligence.', 0.55, 'low'),
('Tracxn', 'tracxn.com', 'email', NULL, 'privacy@tracxn.com', 'Startup database.', 0.50, 'low'),
('Owler', 'owler.com', 'email', NULL, 'privacy@owler.com', 'Business intelligence.', 0.55, 'low'),
('Craft.co', 'craft.co', 'email', NULL, 'privacy@craft.co', 'Company information.', 0.50, 'low'),
('Bombora', 'bombora.com', 'web_form', 'https://bombora.com/privacy', NULL, 'Intent data provider.', 0.55, 'low'),
('TechTarget', 'techtarget.com', 'web_form', 'https://www.techtarget.com/privacy-policy/', NULL, 'B2B intent data.', 0.55, 'low'),
('Demandbase', 'demandbase.com', 'web_form', 'https://www.demandbase.com/privacy-policy/', NULL, 'ABM/intent platform.', 0.55, 'low'),
('6sense', '6sense.com', 'web_form', 'https://6sense.com/privacy-policy/', NULL, 'ABM platform.', 0.50, 'low'),
('Terminus', 'terminus.com', 'web_form', 'https://terminus.com/privacy-policy/', NULL, 'ABM platform.', 0.50, 'low'),
('Madison Logic', 'madisonlogic.com', 'web_form', 'https://www.madisonlogic.com/privacy/', NULL, 'B2B marketing data.', 0.50, 'low'),
('HG Insights', 'hginsights.com', 'email', NULL, 'privacy@hginsights.com', 'Technology intelligence.', 0.50, 'low'),
('Datanyze', 'datanyze.com', 'email', NULL, 'privacy@datanyze.com', 'Sales intelligence.', 0.50, 'low'),
('SimilarWeb', 'similarweb.com', 'web_form', 'https://www.similarweb.com/corp/privacy-policy/', NULL, 'Web analytics.', 0.50, 'low'),
('BuiltWith', 'builtwith.com', 'email', NULL, 'support@builtwith.com', 'Technology profiler.', 0.50, 'low'),
('Siftery', 'siftery.com', 'email', NULL, 'support@siftery.com', 'Technology database.', 0.45, 'low'),
('G2 Stack', 'g2.com', 'web_form', 'https://www.g2.com/privacy', NULL, 'Software marketplace.', 0.50, 'low'),
('Capterra', 'capterra.com', 'web_form', 'https://www.capterra.com/privacy-policy', NULL, 'Software directory.', 0.50, 'low'),
('Gartner Digital Markets', 'gartner.com', 'web_form', 'https://www.gartner.com/en/privacy', NULL, 'Research/marketplace.', 0.55, 'low'),
('TrustRadius', 'trustradius.com', 'web_form', 'https://www.trustradius.com/privacy-policy', NULL, 'Review platform.', 0.50, 'low'),
('Software Advice', 'softwareadvice.com', 'web_form', 'https://www.softwareadvice.com/privacy', NULL, 'Software directory.', 0.50, 'low'),
('GetApp', 'getapp.com', 'web_form', 'https://www.getapp.com/privacy', NULL, 'Software directory.', 0.50, 'low');

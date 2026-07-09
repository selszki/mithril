-- ============================================
-- ACTIVITY LOGS & N8N CONFIGURATION SCHEMA
-- Add these tables for workflow tracking and settings
-- ============================================

USE privacy_guardian;

-- ============================================
-- N8N CONFIGURATION TABLE
-- Store n8n connection settings per user
-- ============================================
CREATE TABLE IF NOT EXISTS n8n_config (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    
    -- Connection settings
    n8n_host VARCHAR(255) DEFAULT 'localhost',
    n8n_port INT DEFAULT 5678,
    n8n_api_key VARCHAR(255),
    n8n_webhook_url VARCHAR(500),
    
    -- Workflow IDs
    main_workflow_id VARCHAR(100),
    monitoring_workflow_id VARCHAR(100),
    automation_workflow_id VARCHAR(100),
    
    -- Sync settings
    auto_sync BOOLEAN DEFAULT TRUE,
    sync_frequency ENUM('manual', 'hourly', 'daily', 'weekly') DEFAULT 'daily',
    last_sync_at TIMESTAMP NULL,
    
    -- Status
    is_connected BOOLEAN DEFAULT FALSE,
    connection_error TEXT,
    
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    UNIQUE KEY unique_user_config (user_id),
    
    INDEX idx_user_sync (user_id, auto_sync)
) ENGINE=InnoDB;

-- ============================================
-- WORKFLOW ACTIVITY LOG
-- Track all n8n workflow executions
-- ============================================
CREATE TABLE IF NOT EXISTS workflow_activity_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    
    -- Execution details
    execution_id VARCHAR(100) NOT NULL,
    workflow_name VARCHAR(255),
    workflow_id VARCHAR(100),
    
    -- Status and results
    status ENUM('started', 'completed', 'failed', 'retrying') DEFAULT 'started',
    execution_time_ms INT,
    
    -- What happened
    action_type ENUM(
        'broker_discovery',
        'optout_request',
        'response_check',
        'new_broker_found',
        'overdue_alert',
        'weekly_report',
        'system_health_check',
        'manual_trigger'
    ),
    
    -- Details
    brokers_discovered INT DEFAULT 0,
    brokers_new INT DEFAULT 0,
    requests_sent INT DEFAULT 0,
    requests_failed INT DEFAULT 0,
    
    -- Raw data
    input_data JSON,
    output_data JSON,
    error_message TEXT,
    
    -- Timestamps
    started_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    completed_at TIMESTAMP NULL,
    
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    
    INDEX idx_user_time (user_id, started_at),
    INDEX idx_workflow (workflow_id, status),
    INDEX idx_action_time (action_type, started_at)
) ENGINE=InnoDB;

-- ============================================
-- BROKER DISCOVERY LOG
-- Track when new brokers are found
-- ============================================
CREATE TABLE IF NOT EXISTS broker_discovery_log (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    workflow_execution_id VARCHAR(100),
    
    -- Broker details
    broker_name VARCHAR(255),
    broker_domain VARCHAR(255),
    discovery_method ENUM('ai_search', 'web_crawl', 'manual_add', 'user_report', 'batch_import'),
    
    -- Source info
    source_url VARCHAR(1000),
    source_description TEXT,
    
    -- Status
    was_added BOOLEAN DEFAULT FALSE,
    was_contacted BOOLEAN DEFAULT FALSE,
    
    -- Discovery metadata
    confidence_score DECIMAL(3,2),
    discovered_data_types JSON,
    
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    
    INDEX idx_user_discovered (user_id, created_at),
    INDEX idx_domain (broker_domain),
    INDEX idx_method (discovery_method)
) ENGINE=InnoDB;

-- ============================================
-- USER STATS VIEW
-- Personal data removal statistics per user
-- ============================================
CREATE OR REPLACE VIEW v_user_stats AS
SELECT 
    u.id as user_id,
    u.email,
    u.full_name,
    
    -- Overview stats
    (SELECT COUNT(*) FROM deletion_requests dr WHERE dr.user_id = u.id) as total_requests,
    (SELECT COUNT(*) FROM deletion_requests dr WHERE dr.user_id = u.id AND dr.status = 'completed') as completed_requests,
    (SELECT COUNT(*) FROM deletion_requests dr WHERE dr.user_id = u.id AND dr.status = 'sent') as pending_requests,
    (SELECT COUNT(*) FROM deletion_requests dr WHERE dr.user_id = u.id AND dr.status = 'failed') as failed_requests,
    
    -- Success rate
    ROUND(
        (SELECT COUNT(*) FROM deletion_requests dr WHERE dr.user_id = u.id AND dr.status = 'completed') * 100.0 / 
        NULLIF((SELECT COUNT(*) FROM deletion_requests dr WHERE dr.user_id = u.id), 0),
        2
    ) as success_rate_pct,
    
    -- Recent activity
    (SELECT COUNT(*) FROM workflow_activity_log wal WHERE wal.user_id = u.id AND wal.started_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) as workflow_runs_30d,
    (SELECT COUNT(*) FROM broker_discovery_log bdl WHERE bdl.user_id = u.id AND bdl.created_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) as brokers_discovered_30d,
    
    -- Latest activity
    (SELECT MAX(started_at) FROM workflow_activity_log wal WHERE wal.user_id = u.id) as last_workflow_run,
    (SELECT MAX(sent_at) FROM deletion_requests dr WHERE dr.user_id = u.id) as last_request_sent,
    
    -- Protection score (0-100)
    LEAST(100, ROUND(
        ((SELECT COUNT(*) FROM deletion_requests dr WHERE dr.user_id = u.id AND dr.status = 'completed') * 2) +
        ((SELECT COUNT(*) FROM deletion_requests dr WHERE dr.user_id = u.id AND dr.status = 'sent') * 1)
    )) as protection_score

FROM users u
WHERE u.is_active = TRUE;

-- ============================================
-- STORED PROCEDURES FOR ACTIVITY LOGS
-- ============================================

DELIMITER //

-- Get user's recent activity
CREATE PROCEDURE IF NOT EXISTS sp_get_user_activity(
    IN p_user_id INT,
    IN p_limit INT
)
BEGIN
    SELECT 
        wal.*,
        TIMESTAMPDIFF(MINUTE, wal.started_at, COALESCE(wal.completed_at, NOW())) as duration_minutes
    FROM workflow_activity_log wal
    WHERE wal.user_id = p_user_id
    ORDER BY wal.started_at DESC
    LIMIT p_limit;
END //

-- Get broker discovery summary
CREATE PROCEDURE IF NOT EXISTS sp_get_discovery_summary(
    IN p_user_id INT
)
BEGIN
    SELECT 
        DATE(created_at) as discovery_date,
        COUNT(*) as brokers_found,
        SUM(CASE WHEN was_added THEN 1 ELSE 0 END) as added_to_system,
        discovery_method
    FROM broker_discovery_log
    WHERE user_id = p_user_id
      AND created_at >= DATE_SUB(NOW(), INTERVAL 90 DAY)
    GROUP BY DATE(created_at), discovery_method
    ORDER BY discovery_date DESC;
END //

-- Get user dashboard stats
CREATE PROCEDURE IF NOT EXISTS sp_get_user_dashboard_stats(
    IN p_user_id INT
)
BEGIN
    SELECT * FROM v_user_stats WHERE user_id = p_user_id;
END //

DELIMITER ;

-- Insert sample workflow activity for demo
INSERT INTO workflow_activity_log (
    user_id, execution_id, workflow_name, workflow_id, 
    status, action_type, brokers_discovered, brokers_new, 
    requests_sent, started_at, completed_at
) 
SELECT 
    id, 'demo-001', 'Monthly Broker Scan', 'main-workflow',
    'completed', 'broker_discovery', 12, 3, 8,
    DATE_SUB(NOW(), INTERVAL 2 DAY), DATE_SUB(NOW(), INTERVAL 1 DAY)
FROM users WHERE is_active = TRUE LIMIT 1;

-- Insert sample broker discovery
INSERT INTO broker_discovery_log (
    user_id, workflow_execution_id, broker_name, broker_domain,
    discovery_method, confidence_score, was_added, discovered_data_types
)
SELECT 
    id, 'demo-001', 'NewDataBroker Inc', 'newdatabroker.com',
    'ai_search', 0.85, TRUE, '["address", "phone", "email"]'
FROM users WHERE is_active = TRUE LIMIT 1;

SELECT 'Activity logs schema created successfully' as message;
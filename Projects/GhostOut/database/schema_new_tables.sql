-- Add new tables for production features
CREATE TABLE IF NOT EXISTS user_settings (
    user_id INT PRIMARY KEY,
    retention_requests_days INT DEFAULT 2555,
    retention_logs_days INT DEFAULT 1095,
    retention_audit_days INT DEFAULT 2555,
    auto_delete_after_days INT DEFAULT NULL,
    dark_mode BOOLEAN DEFAULT TRUE,
    language VARCHAR(10) DEFAULT 'en-US',
    timezone VARCHAR(50) DEFAULT 'America/Los_Angeles',
    compact_mode BOOLEAN DEFAULT FALSE,
    email_notifications BOOLEAN DEFAULT TRUE,
    notify_broker_response BOOLEAN DEFAULT TRUE,
    notify_new_broker_discovered BOOLEAN DEFAULT TRUE,
    notify_weekly_summary BOOLEAN DEFAULT TRUE,
    notify_cost_alerts BOOLEAN DEFAULT TRUE,
    cost_alert_threshold DECIMAL(10,2) DEFAULT 10.00,
    keyboard_shortcuts_enabled BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS notifications (
    id INT AUTO_INCREMENT PRIMARY KEY,
    user_id INT NOT NULL,
    type ENUM('broker_response', 'new_broker', 'weekly_summary', 'cost_alert', 'system', 'reminder') NOT NULL,
    title VARCHAR(255) NOT NULL,
    message TEXT NOT NULL,
    broker_id INT NULL,
    request_id INT NULL,
    related_data JSON,
    is_read BOOLEAN DEFAULT FALSE,
    is_sent BOOLEAN DEFAULT FALSE,
    sent_at TIMESTAMP NULL,
    read_at TIMESTAMP NULL,
    channels JSON DEFAULT '["dashboard"]',
    email_sent BOOLEAN DEFAULT FALSE,
    expires_at TIMESTAMP DEFAULT (CURRENT_TIMESTAMP + INTERVAL 30 DAY),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (broker_id) REFERENCES brokers(id) ON DELETE SET NULL,
    FOREIGN KEY (request_id) REFERENCES deletion_requests(id) ON DELETE SET NULL,
    INDEX idx_user_unread (user_id, is_read, created_at DESC),
    INDEX idx_expiration (expires_at)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS health_checks (
    id INT AUTO_INCREMENT PRIMARY KEY,
    service_name VARCHAR(100) NOT NULL,
    service_type ENUM('database', 'dashboard_api', 'dashboard_web', 'n8n', 'automation', 'smtp', 'external_api') NOT NULL,
    check_type VARCHAR(50) NOT NULL,
    endpoint VARCHAR(500),
    status ENUM('healthy', 'degraded', 'unhealthy', 'unknown') DEFAULT 'unknown',
    response_time_ms INT,
    http_status_code INT,
    error_message TEXT,
    error_count INT DEFAULT 0,
    last_error_at TIMESTAMP NULL,
    metadata JSON,
    checked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    INDEX idx_service_time (service_name, checked_at DESC),
    INDEX idx_status (status)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS keyboard_shortcuts (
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

-- Insert default keyboard shortcuts for user 1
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


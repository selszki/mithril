-- GhostOut Database Initialization
-- Run this once to set up the schema

CREATE DATABASE IF NOT EXISTS ghostout;
USE ghostout;

-- Drop tables if they exist (for clean reinstall)
DROP TABLE IF EXISTS removal_requests;
DROP TABLE IF EXISTS previous_addresses;
DROP TABLE IF EXISTS run_history;
DROP TABLE IF EXISTS email_templates;
DROP TABLE IF EXISTS brokers;
DROP TABLE IF EXISTS personal_info;

-- Personal information table
CREATE TABLE personal_info (
    id INT PRIMARY KEY AUTO_INCREMENT,
    full_name VARCHAR(255) NOT NULL,
    email VARCHAR(255) NOT NULL,
    phone VARCHAR(50),
    dob DATE,
    current_address TEXT,
    city VARCHAR(100),
    state VARCHAR(50),
    zip VARCHAR(20),
    jurisdiction VARCHAR(50) DEFAULT 'CCPA/CPRA',
    request_basis VARCHAR(50) DEFAULT 'CCPA/CPRA',
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

-- Previous addresses (for comprehensive removal)
CREATE TABLE previous_addresses (
    id INT PRIMARY KEY AUTO_INCREMENT,
    personal_info_id INT,
    address TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (personal_info_id) REFERENCES personal_info(id) ON DELETE CASCADE
);

-- Data brokers table
CREATE TABLE brokers (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(255) NOT NULL,
    url VARCHAR(500) NOT NULL,
    removal_url VARCHAR(500),
    category VARCHAR(100),
    requires_verification BOOLEAN DEFAULT FALSE,
    requires_email BOOLEAN DEFAULT FALSE,
    requires_phone BOOLEAN DEFAULT FALSE,
    requires_dob BOOLEAN DEFAULT FALSE,
    requires_address BOOLEAN DEFAULT FALSE,
    has_captcha BOOLEAN DEFAULT FALSE,
    has_opt_out_form BOOLEAN DEFAULT FALSE,
    success_rate DECIMAL(5,2) DEFAULT 0,
    avg_response_days INT DEFAULT 0,
    last_tried DATETIME,
    last_success DATETIME,
    status ENUM('pending', 'success', 'failed', 'skipped', 'requires-followup') DEFAULT 'pending',
    notes TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
    INDEX idx_status (status),
    INDEX idx_category (category)
);

-- Removal requests log
CREATE TABLE removal_requests (
    id INT PRIMARY KEY AUTO_INCREMENT,
    run_id VARCHAR(100),
    broker_id INT,
    personal_info_id INT,
    request_date DATETIME DEFAULT CURRENT_TIMESTAMP,
    completion_date DATETIME,
    status ENUM('submitted', 'pending', 'success', 'failed', 'requires-followup') DEFAULT 'submitted',
    letter_sent TEXT,
    response_received BOOLEAN DEFAULT FALSE,
    response_notes TEXT,
    retry_count INT DEFAULT 0,
    error_message TEXT,
    FOREIGN KEY (broker_id) REFERENCES brokers(id) ON DELETE SET NULL,
    FOREIGN KEY (personal_info_id) REFERENCES personal_info(id) ON DELETE SET NULL,
    INDEX idx_broker (broker_id),
    INDEX idx_status (status),
    INDEX idx_request_date (request_date),
    INDEX idx_run_id (run_id)
);

-- Run history for n8n workflow
CREATE TABLE run_history (
    id INT PRIMARY KEY AUTO_INCREMENT,
    run_id VARCHAR(100) NOT NULL,
    start_time DATETIME NOT NULL,
    end_time DATETIME,
    status ENUM('running', 'completed', 'failed', 'partial-success') DEFAULT 'running',
    total_brokers INT DEFAULT 0,
    successful INT DEFAULT 0,
    failed INT DEFAULT 0,
    skipped INT DEFAULT 0,
    emails_sent INT DEFAULT 0,
    error_log TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Email templates
CREATE TABLE email_templates (
    id INT PRIMARY KEY AUTO_INCREMENT,
    name VARCHAR(100) NOT NULL,
    subject VARCHAR(500),
    body TEXT NOT NULL,
    template_type ENUM('removal-request', 'follow-up', 'confirmation', 'summary') NOT NULL,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
);

-- Insert default email template
INSERT INTO email_templates (name, subject, body, template_type) VALUES
('Default CCPA Removal', 
 'California Consumer Privacy Rights - Data Deletion Request',
 'Dear Sir/Madam,\n\nI am writing to request immediate deletion of my personal information pursuant to the California Consumer Privacy Rights Act (CCPA/CPRA).\n\nMy Information:\n- Full Name: {{full_name}}\n- Email: {{email}}\n- Phone: {{phone}}\n- Address: {{current_address}}\n- Date of Birth: {{dob}}\n\nPlease confirm in writing when my data has been deleted and when third parties have been notified.\n\nIf you have any questions, please contact me at {{email}}.\n\nSincerely,\n{{full_name}}',
 'removal-request');

-- Insert placeholder personal info (UPDATE THIS WITH YOUR DATA)
INSERT INTO personal_info (full_name, email, phone, dob, current_address, city, state, zip) VALUES
('YOUR_NAME_HERE', 'your@email.com', '+15551234567', '1990-01-15', '123 Main St, City, State 12345', 'City', 'ST', '12345');

SELECT 'Database initialized successfully!' as status;

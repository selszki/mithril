-- Privacy Guardian Dashboard Queries
-- Run these in MySQL to monitor your data removal progress

-- ============================================
-- DASHBOARD SUMMARY
-- ============================================

-- Quick overview of current state
CALL sp_get_dashboard_summary();

-- Alternative manual query
SELECT 
    (SELECT COUNT(*) FROM brokers WHERE is_active = TRUE) as active_brokers,
    (SELECT COUNT(*) FROM brokers WHERE is_active = TRUE AND optout_method = 'email') as email_automatable,
    (SELECT COUNT(*) FROM deletion_requests WHERE status = 'sent' AND sent_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) as requests_this_month,
    (SELECT COUNT(*) FROM deletion_requests WHERE status = 'completed' AND completed_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) as completed_this_month,
    (SELECT COUNT(*) FROM broker_responses WHERE received_at >= DATE_SUB(NOW(), INTERVAL 30 DAY)) as responses_this_month;

-- ============================================
-- BROKER MANAGEMENT
-- ============================================

-- All active brokers with their opt-out methods
SELECT 
    broker_name,
    canonical_domain,
    optout_method,
    requires_captcha,
    requires_verification,
    average_response_days,
    confidence
FROM brokers 
WHERE is_active = TRUE 
ORDER BY optout_method, broker_name;

-- Brokers by automation capability
SELECT 
    optout_method,
    COUNT(*) as broker_count,
    GROUP_CONCAT(broker_name SEPARATOR ', ') as examples
FROM brokers 
WHERE is_active = TRUE 
GROUP BY optout_method
ORDER BY broker_count DESC;

-- High priority brokers requiring attention
SELECT 
    broker_name,
    canonical_domain,
    optout_method,
    notes
FROM brokers 
WHERE is_active = TRUE 
  AND priority IN ('high', 'critical')
ORDER BY priority, broker_name;

-- Recently discovered brokers
SELECT 
    broker_name,
    canonical_domain,
    optout_method,
    confidence,
    last_discovered_at
FROM brokers 
WHERE last_discovered_at >= DATE_SUB(NOW(), INTERVAL 7 DAY)
ORDER BY last_discovered_at DESC;

-- ============================================
-- REQUEST TRACKING
-- ============================================

-- Recent deletion requests
SELECT 
    dr.run_id,
    dr.broker_name,
    dr.method,
    dr.status,
    dr.sent_at,
    dr.response_received
FROM deletion_requests dr
ORDER BY dr.created_at DESC
LIMIT 20;

-- Requests pending response (over 30 days)
SELECT 
    dr.broker_name,
    dr.broker_domain,
    dr.method,
    dr.sent_at,
    DATEDIFF(CURRENT_TIMESTAMP, dr.sent_at) as days_waiting
FROM deletion_requests dr
WHERE dr.status IN ('sent', 'pending_response')
  AND dr.response_received = FALSE
  AND DATEDIFF(CURRENT_TIMESTAMP, dr.sent_at) > 30
ORDER BY days_waiting DESC;

-- Success/failure rates by broker
SELECT 
    b.broker_name,
    COUNT(*) as total_requests,
    SUM(CASE WHEN dr.status = 'completed' THEN 1 ELSE 0 END) as successful,
    SUM(CASE WHEN dr.status = 'failed' THEN 1 ELSE 0 END) as failed,
    ROUND(SUM(CASE WHEN dr.status = 'completed' THEN 1 ELSE 0 END) / COUNT(*) * 100, 1) as success_rate_pct
FROM deletion_requests dr
JOIN brokers b ON dr.broker_id = b.id
GROUP BY b.id
HAVING total_requests > 1
ORDER BY success_rate_pct ASC, total_requests DESC;

-- ============================================
-- RUN HISTORY ANALYSIS
-- ============================================

-- Recent run history
SELECT * FROM run_history ORDER BY started_at DESC LIMIT 10;

-- Monthly statistics (using view)
SELECT * FROM v_monthly_stats LIMIT 12;

-- Detailed monthly breakdown
SELECT 
    DATE_FORMAT(started_at, '%Y-%m') as month,
    COUNT(*) as total_runs,
    SUM(brokers_discovered) as brokers_discovered,
    SUM(requests_sent) as requests_sent,
    SUM(requests_failed) as requests_failed,
    SUM(requests_manual) as requests_manual,
    ROUND(AVG(TIMESTAMPDIFF(MINUTE, started_at, completed_at)), 1) as avg_duration_minutes,
    SUM(CASE WHEN status = 'completed' THEN 1 ELSE 0 END) as successful_runs,
    SUM(CASE WHEN status = 'failed' THEN 1 ELSE 0 END) as failed_runs
FROM run_history
GROUP BY DATE_FORMAT(started_at, '%Y-%m')
ORDER BY month DESC;

-- ============================================
-- RESPONSE TRACKING
-- ============================================

-- All broker responses
SELECT 
    br.id,
    b.broker_name,
    br.response_type,
    br.response_source,
    br.received_at,
    br.verification_completed
FROM broker_responses br
JOIN deletion_requests dr ON br.request_id = dr.id
JOIN brokers b ON dr.broker_id = b.id
ORDER BY br.received_at DESC
LIMIT 20;

-- Pending verification
SELECT 
    b.broker_name,
    br.response_type,
    br.received_at,
    DATEDIFF(CURRENT_TIMESTAMP, br.received_at) as days_pending
FROM broker_responses br
JOIN deletion_requests dr ON br.request_id = dr.id
JOIN brokers b ON dr.broker_id = b.id
WHERE br.verification_completed = FALSE
ORDER BY br.received_at ASC;

-- ============================================
-- AUDIT & COMPLIANCE
-- ============================================

-- Recent audit log entries
SELECT 
    run_id,
    action,
    status,
    details,
    created_at
FROM audit_log
ORDER BY created_at DESC
LIMIT 50;

-- Actions by type
SELECT 
    action,
    COUNT(*) as count,
    MIN(created_at) as first_occurrence,
    MAX(created_at) as last_occurrence
FROM audit_log
GROUP BY action
ORDER BY count DESC;

-- ============================================
-- ACTION ITEMS
-- ============================================

-- Brokers requiring manual intervention
CALL sp_get_brokers_requiring_attention();

-- Manual query for pending items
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

-- Brokers that need follow-up (no response after expected time)
SELECT 
    dr.broker_name,
    dr.method,
    dr.sent_at,
    b.average_response_days,
    DATEDIFF(CURRENT_TIMESTAMP, dr.sent_at) as days_elapsed,
    DATEDIFF(CURRENT_TIMESTAMP, dr.sent_at) - COALESCE(b.average_response_days, 30) as days_overdue
FROM deletion_requests dr
JOIN brokers b ON dr.broker_id = b.id
WHERE dr.status = 'sent'
  AND dr.response_received = FALSE
  AND DATEDIFF(CURRENT_TIMESTAMP, dr.sent_at) > COALESCE(b.average_response_days, 30)
ORDER BY days_overdue DESC;

-- ============================================
-- DATA QUALITY CHECKS
-- ============================================

-- Brokers with missing opt-out information
SELECT 
    broker_name,
    canonical_domain,
    optout_method,
    optout_url IS NULL as missing_url,
    optout_email IS NULL as missing_email,
    confidence
FROM brokers 
WHERE is_active = TRUE 
  AND (optout_url IS NULL OR optout_email IS NULL)
  AND optout_method IN ('email', 'web_form')
ORDER BY confidence ASC;

-- Duplicate domain check
SELECT 
    canonical_domain,
    COUNT(*) as count,
    GROUP_CONCAT(broker_name SEPARATOR ', ') as names
FROM brokers
GROUP BY canonical_domain
HAVING count > 1;

-- Low confidence brokers
SELECT 
    broker_name,
    canonical_domain,
    confidence,
    notes
FROM brokers 
WHERE confidence < 0.7
ORDER BY confidence ASC;

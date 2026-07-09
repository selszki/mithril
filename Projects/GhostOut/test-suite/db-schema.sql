-- GhostOut Test Suite
-- Run with: mysql -u root -D privacy_guardian < test-suite/db-schema.sql

-- ============================================
-- TEST 1: Schema Validation
-- ============================================
SELECT '=== TEST 1: SCHEMA VALIDATION ===' as test_name;

-- Check required tables exist
SELECT COUNT(*) as table_count FROM information_schema.tables 
WHERE table_schema = 'privacy_guardian' 
AND table_name IN (
    'users', 'brokers', 'deletion_requests', 'run_history', 
    'audit_log', 'broker_responses', 'encryption_keys', 'sessions',
    'security_events', 'rate_limits', 'notifications', 'health_checks',
    'user_settings', 'keyboard_shortcuts', 'data_discoveries', 'scan_results'
);

-- Check users table structure
SELECT COLUMN_NAME, DATA_TYPE, IS_NULLABLE, COLUMN_KEY 
FROM information_schema.columns 
WHERE table_schema = 'privacy_guardian' AND table_name = 'users'
ORDER BY ORDINAL_POSITION;

-- Check brokers table structure  
SELECT COLUMN_NAME, DATA_TYPE, IS_NULLABLE, COLUMN_KEY 
FROM information_schema.columns 
WHERE table_schema = 'privacy_guardian' AND table_name = 'brokers'
ORDER BY ORDINAL_POSITION;

-- Check encryption_keys table
SELECT COLUMN_NAME, DATA_TYPE, IS_NULLABLE, COLUMN_KEY 
FROM information_schema.columns 
WHERE table_schema = 'privacy_guardian' AND table_name = 'encryption_keys'
ORDER BY ORDINAL_POSITION;

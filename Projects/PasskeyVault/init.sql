-- PasskeyVault MySQL schema
CREATE TABLE IF NOT EXISTS users (
    id VARCHAR(32) PRIMARY KEY,
    email VARCHAR(255) UNIQUE NOT NULL,
    verifier VARCHAR(255),
    salt VARCHAR(64),
    auth_method ENUM('passphrase', 'passkey') NOT NULL,
    passkey_credential_id VARCHAR(255),
    passkey_public_key TEXT,
    passkey_sign_count INT DEFAULT 0,
    created_at BIGINT,
    last_check_in BIGINT,
    tier ENUM('free', 'plus', 'lifetime', 'family') DEFAULT 'free',
    INDEX idx_email (email),
    INDEX idx_auth_method (auth_method)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS vault_blobs (
    user_id VARCHAR(32) PRIMARY KEY,
    encrypted_blob TEXT NOT NULL,
    nonce VARCHAR(64),
    fingerprint VARCHAR(64),
    version INT DEFAULT 1,
    updated_at BIGINT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS devices (
    id VARCHAR(32) PRIMARY KEY,
    user_id VARCHAR(32) NOT NULL,
    name VARCHAR(128),
    public_key TEXT,
    encrypted_vault_key TEXT,
    created_at BIGINT,
    last_seen BIGINT,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_id (user_id)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS audit_log (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    user_id VARCHAR(32),
    action VARCHAR(64),
    ip_address VARCHAR(45),
    user_agent TEXT,
    details TEXT,
    created_at BIGINT,
    INDEX idx_user_id (user_id),
    INDEX idx_created_at (created_at)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

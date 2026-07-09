-- PasskeyVault Schema
CREATE TABLE IF NOT EXISTS users (
    id          VARCHAR(16) PRIMARY KEY,
    email       VARCHAR(255) UNIQUE NOT NULL,
    verifier    VARCHAR(255),      -- Argon2id hash (passphrase fallback only)
    salt        VARCHAR(64),      -- Base64 salt for passphrase
    auth_method ENUM('passkey','passphrase') DEFAULT 'passkey',
    tier        ENUM('free','plus','lifetime','family') DEFAULT 'free',
    created_at  BIGINT UNSIGNED NOT NULL,
    last_check_in BIGINT UNSIGNED,
    INDEX idx_email (email)
);

CREATE TABLE IF NOT EXISTS devices (
    id                  VARCHAR(16) PRIMARY KEY,
    user_id             VARCHAR(16) NOT NULL,
    name                VARCHAR(255) NOT NULL,  -- e.g. "MacBook Pro"
    public_key          TEXT NOT NULL,          -- Ed25519 public key (base64)
    encrypted_vault_key TEXT NOT NULL,         -- Vault key wrapped for this device
    cred_id             VARCHAR(64),            -- WebAuthn credential ID
    transports           JSON,                   -- USB, NFC, BLE, etc.
    aaguid              VARCHAR(36) DEFAULT '00000000-0000-0000-0000-000000000000',
    sign_count          BIGINT UNSIGNED DEFAULT 0,
    created_at          BIGINT UNSIGNED NOT NULL,
    last_seen           BIGINT UNSIGNED,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_id (user_id)
);

CREATE TABLE IF NOT EXISTS vault (
    user_id       VARCHAR(16) PRIMARY KEY,
    encrypted_blob TEXT NOT NULL,   -- AES-256-GCM encrypted vault JSON (base64)
    nonce         VARCHAR(32) NOT NULL,  -- Base64 nonce
    version       INT UNSIGNED DEFAULT 1,
    fingerprint   VARCHAR(44) NOT NULL,  -- SHA-256 of encrypted blob
    updated_at    BIGINT UNSIGNED NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS shares (
    id                  VARCHAR(16) PRIMARY KEY,
    entry_id            VARCHAR(16) NOT NULL,  -- Entry UUID on share owner's side
    from_user_id        VARCHAR(16) NOT NULL,
    to_user_id          VARCHAR(16) NOT NULL,
    encrypted_share_key TEXT NOT NULL,   -- Vault entry key wrapped for recipient
    created_at          BIGINT UNSIGNED NOT NULL,
    FOREIGN KEY (from_user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (to_user_id)   REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_to_user (to_user_id)
);

CREATE TABLE IF NOT EXISTS emergency_access (
    id              VARCHAR(16) PRIMARY KEY,
    from_user_id     VARCHAR(16) NOT NULL,  -- vault owner
    to_user_id      VARCHAR(16) NOT NULL,   -- designated recipient
    status          ENUM('pending','approved','rejected','expired') DEFAULT 'pending',
    requested_at    BIGINT UNSIGNED NOT NULL,
    resolved_at     BIGINT UNSIGNED,
    FOREIGN KEY (from_user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (to_user_id)   REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS sessions (
    token     VARCHAR(64) PRIMARY KEY,
    user_id   VARCHAR(16) NOT NULL,
    device_id VARCHAR(16),
    expires_at BIGINT UNSIGNED NOT NULL,
    created_at BIGINT UNSIGNED NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_expires (expires_at)
);
    created_at          BIGINT UNSIGNED NOT NULL,
    last_seen           BIGINT UNSIGNED,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_id (user_id)
);

CREATE TABLE IF NOT EXISTS vaults (
    user_id         VARCHAR(16) PRIMARY KEY,
    encrypted_blob  MEDIUMBLOB NOT NULL,   -- AES-256-GCM encrypted vault
    nonce           VARCHAR(32) NOT NULL, -- Base64 nonce
    version         INT UNSIGNED DEFAULT 1,
    fingerprint     VARCHAR(64),          -- SHA-256 of encrypted blob
    updated_at      BIGINT UNSIGNED NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS recovery (
    id              VARCHAR(16) PRIMARY KEY,
    user_id         VARCHAR(16) NOT NULL,
    recovery_method ENUM('dead_mans_switch','emergency_key','smart_contract') NOT NULL,
    config          JSON NOT NULL,       -- interval, recipient info, etc.
    last_triggered  BIGINT UNSIGNED,
    status          ENUM('active','triggered','cancelled') DEFAULT 'active',
    created_at      BIGINT UNSIGNED NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE,
    INDEX idx_user_recovery (user_id, status)
);

CREATE TABLE IF NOT EXISTS shares (
    id                  VARCHAR(16) PRIMARY KEY,
    entry_id            VARCHAR(16) NOT NULL,  -- encrypted entry ID
    from_user_id        VARCHAR(16) NOT NULL,
    to_user_id          VARCHAR(16) NOT NULL,
    encrypted_share_key TEXT NOT NULL,       -- wrapped with recipient's public key
    status              ENUM('pending','accepted','revoked') DEFAULT 'pending',
    created_at          BIGINT UNSIGNED NOT NULL,
    FOREIGN KEY (from_user_id) REFERENCES users(id) ON DELETE CASCADE,
    FOREIGN KEY (to_user_id) REFERENCES users(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS audit_log (
    id          BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    user_id     VARCHAR(16),
    device_id   VARCHAR(16),
    action      VARCHAR(64) NOT NULL,   -- login, vault_update, device_added, share_sent
    ip_address  VARCHAR(45),
    user_agent  VARCHAR(512),
    created_at  BIGINT UNSIGNED NOT NULL,
    INDEX idx_user_action (user_id, action),
    INDEX idx_created (created_at)
);

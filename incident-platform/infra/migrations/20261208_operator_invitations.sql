-- Admin-issued operator invitations (email + role, single-use accept link).
-- The operator API creates this table automatically at startup.
-- This file is for teams that manage migrations manually.

CREATE TABLE IF NOT EXISTS operator_invitations (
    id VARCHAR(32) PRIMARY KEY,
    email VARCHAR(320) NOT NULL,
    role VARCHAR(20) NOT NULL,
    token_hash VARCHAR(64) NULL UNIQUE,
    invited_by VARCHAR(320) NOT NULL,
    created_at DATETIME NOT NULL,
    expires_at DATETIME NOT NULL,
    accepted_at DATETIME NULL,
    revoked_at DATETIME NULL,
    user_id INT NULL,
    INDEX ix_operator_invitations_email (email)
);

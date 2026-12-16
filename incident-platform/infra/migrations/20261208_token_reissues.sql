-- Self-service replacement of lost or leaked application tokens.
--
-- The operator API creates this table automatically at startup.
-- This file is for teams that manage migrations manually.
-- retrieval_token_hash stores a SHA-256 hash; the raw link exists only in email.

CREATE TABLE IF NOT EXISTS mcp_token_reissues (
    id VARCHAR(32) PRIMARY KEY,
    application_id VARCHAR(64) NOT NULL,
    email VARCHAR(320) NOT NULL,
    reason VARCHAR(16) NOT NULL,
    status VARCHAR(24) NOT NULL,
    requester_ip VARCHAR(64) NULL,
    requested_at DATETIME NOT NULL,
    decided_by VARCHAR(320) NULL,
    decided_at DATETIME NULL,
    decision_reason TEXT NULL,
    retrieval_token_hash VARCHAR(64) NULL UNIQUE,
    retrieval_expires_at DATETIME NULL,
    retrieved_at DATETIME NULL,
    new_token_prefix VARCHAR(16) NULL,
    old_tokens_affected INT NULL,
    INDEX ix_mcp_token_reissues_application_id (application_id),
    INDEX ix_mcp_token_reissues_status (status),
    INDEX ix_mcp_token_reissues_requested_at (requested_at)
);

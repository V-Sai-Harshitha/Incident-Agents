-- Read-only incident access for external application owners (/my-incidents).
--
-- The operator API creates these tables automatically at startup.
-- This file is for teams that manage migrations manually.
-- Token columns store SHA-256 hashes only; raw values exist only in the
-- emailed sign-in link and in the viewer's browser tab.

CREATE TABLE IF NOT EXISTS viewer_sign_in_links (
    id INT AUTO_INCREMENT PRIMARY KEY,
    email VARCHAR(320) NOT NULL,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    expires_at DATETIME NOT NULL,
    used_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX ix_viewer_sign_in_links_email (email)
);

CREATE TABLE IF NOT EXISTS viewer_sessions (
    id INT AUTO_INCREMENT PRIMARY KEY,
    email VARCHAR(320) NOT NULL,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    expires_at DATETIME NOT NULL,
    revoked_at DATETIME NULL,
    created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    INDEX ix_viewer_sessions_email (email),
    INDEX ix_viewer_sessions_expires_at (expires_at)
);

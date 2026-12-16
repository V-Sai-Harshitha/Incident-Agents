-- Registered external applications and their MCP bearer tokens.
--
-- Applied automatically: the operator API creates these tables at startup and
-- the MCP server creates them on first use. This file is for teams that manage
-- migrations manually. Run against the platform database (incident_platform).
--
-- Only SHA-256 hashes of tokens are stored. token_prefix holds the first 12
-- characters (e.g. "ipt_AbCdEfGh") so admins can recognize a token; it cannot
-- be used to authenticate.

CREATE TABLE IF NOT EXISTS mcp_applications (
  id VARCHAR(64) NOT NULL PRIMARY KEY,
  name VARCHAR(160) NOT NULL,
  description TEXT NULL,
  incident_id_prefix VARCHAR(64) NOT NULL,
  permissions VARCHAR(255) NOT NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'active',
  created_by VARCHAR(320) NULL,
  created_at DATETIME NOT NULL,
  updated_at DATETIME NOT NULL,
  deactivated_at DATETIME NULL,
  UNIQUE KEY uq_mcp_applications_prefix (incident_id_prefix),
  INDEX ix_mcp_applications_status (status)
);

CREATE TABLE IF NOT EXISTS mcp_application_tokens (
  id VARCHAR(32) NOT NULL PRIMARY KEY,
  application_id VARCHAR(64) NOT NULL,
  name VARCHAR(120) NOT NULL,
  token_hash CHAR(64) NOT NULL,
  token_prefix VARCHAR(16) NOT NULL,
  created_by VARCHAR(320) NULL,
  created_at DATETIME NOT NULL,
  expires_at DATETIME NULL,
  revoked_at DATETIME NULL,
  revoked_by VARCHAR(320) NULL,
  last_used_at DATETIME NULL,
  UNIQUE KEY uq_mcp_application_tokens_hash (token_hash),
  INDEX ix_mcp_application_tokens_application (application_id),
  INDEX ix_mcp_application_tokens_expires (expires_at),
  CONSTRAINT fk_mcp_application_tokens_application
    FOREIGN KEY (application_id) REFERENCES mcp_applications (id) ON DELETE CASCADE
);

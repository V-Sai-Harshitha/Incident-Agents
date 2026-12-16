-- Application access requests: portal users ask for an application to be
-- registered; platform admins approve or reject.
--
-- Applied automatically: the operator API creates this table at startup and
-- the MCP server creates it on first use. This file is for teams that manage
-- migrations manually. Run against the platform database (incident_platform).
--
-- A request never carries token material. Approving a request runs the normal
-- registration, and the resulting token is shown once, to the deciding admin.

CREATE TABLE IF NOT EXISTS mcp_application_requests (
  id VARCHAR(32) NOT NULL PRIMARY KEY,
  application_name VARCHAR(160) NOT NULL,
  description TEXT NULL,
  owning_team VARCHAR(160) NULL,
  contact VARCHAR(320) NULL,
  environment VARCHAR(32) NULL,
  permissions VARCHAR(255) NOT NULL,
  incident_id_prefix VARCHAR(64) NULL,
  access_days INT NULL,
  status VARCHAR(16) NOT NULL DEFAULT 'pending',
  requested_by VARCHAR(320) NOT NULL,
  requested_at DATETIME NOT NULL,
  decided_by VARCHAR(320) NULL,
  decided_at DATETIME NULL,
  decision_reason TEXT NULL,
  application_id VARCHAR(64) NULL,
  INDEX ix_mcp_application_requests_status (status),
  INDEX ix_mcp_application_requests_requested_by (requested_by)
);

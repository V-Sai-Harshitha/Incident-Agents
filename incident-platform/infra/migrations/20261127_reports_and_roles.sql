-- Report store table and operator roles.
--
-- These changes are applied automatically: the worker and MCP server create
-- incident_reports on first use, and the operator API adds users.role and
-- incident_analyses.application_id at startup. This file documents the schema
-- for teams that manage migrations manually.

CREATE TABLE IF NOT EXISTS incident_reports (
  incident_id VARCHAR(200) NOT NULL PRIMARY KEY,
  application_id VARCHAR(120) NULL,
  status VARCHAR(64) NULL,
  severity VARCHAR(32) NULL,
  incident_type VARCHAR(255) NULL,
  category VARCHAR(64) NULL,
  source VARCHAR(255) NULL,
  component VARCHAR(255) NULL,
  summary TEXT NULL,
  root_cause TEXT NULL,
  error_type VARCHAR(255) NULL,
  confidence VARCHAR(32) NULL,
  fingerprint VARCHAR(64) NULL,
  occurrence_count INTEGER NOT NULL DEFAULT 1,
  workflow_id VARCHAR(255) NULL,
  generated_at DATETIME NULL,
  updated_at DATETIME NULL,
  report LONGTEXT NOT NULL,
  INDEX ix_incident_reports_application_id (application_id),
  INDEX ix_incident_reports_status (status),
  INDEX ix_incident_reports_fingerprint (fingerprint),
  INDEX ix_incident_reports_generated_at (generated_at),
  INDEX ix_incident_reports_updated_at (updated_at)
);

-- viewer: read incidents; approver: also analyze and approve/reject; admin: also manage users.
ALTER TABLE users ADD COLUMN role VARCHAR(20) NOT NULL DEFAULT 'viewer';

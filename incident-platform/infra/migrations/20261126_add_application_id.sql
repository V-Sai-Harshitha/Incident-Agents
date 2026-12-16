-- Multi-application ownership for incident analyses.
-- Run once against the platform MySQL database.

ALTER TABLE incident_analyses
  ADD COLUMN application_id VARCHAR(120) NULL;

CREATE INDEX ix_incident_analyses_application_id
  ON incident_analyses (application_id);

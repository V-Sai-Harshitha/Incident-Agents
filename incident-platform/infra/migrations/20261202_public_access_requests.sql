-- Public application onboarding: extends access requests with the delivery
-- channel, requester email verification, and single-use credential retrieval.
--
-- The operator API applies these column additions automatically at startup.
-- This file is for teams that manage migrations manually.
-- Token columns store SHA-256 hashes only; raw values travel once in email links.

ALTER TABLE mcp_application_requests ADD COLUMN channel VARCHAR(16) NOT NULL DEFAULT 'portal';
ALTER TABLE mcp_application_requests ADD COLUMN email VARCHAR(320) NULL;
ALTER TABLE mcp_application_requests ADD COLUMN email_verified_at DATETIME NULL;
ALTER TABLE mcp_application_requests ADD COLUMN verification_token_hash VARCHAR(64) NULL;
ALTER TABLE mcp_application_requests ADD COLUMN verification_expires_at DATETIME NULL;
ALTER TABLE mcp_application_requests ADD COLUMN retrieval_token_hash VARCHAR(64) NULL;
ALTER TABLE mcp_application_requests ADD COLUMN retrieval_expires_at DATETIME NULL;
ALTER TABLE mcp_application_requests ADD COLUMN retrieved_at DATETIME NULL;

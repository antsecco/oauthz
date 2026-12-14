-- Sessions keep a workspace selection. OAuth grants keep the context that was authorized.
-- Keep project IDs when a project is deleted so validation cannot widen an existing grant.
ALTER TABLE sessions
    ADD COLUMN org_id TEXT,
    ADD COLUMN project_id TEXT,
    ADD CONSTRAINT sessions_workspace CHECK (project_id IS NULL OR org_id IS NOT NULL);

ALTER TABLE authorization_codes ADD COLUMN project_id TEXT;
ALTER TABLE refresh_tokens ADD COLUMN project_id TEXT;

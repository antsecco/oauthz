-- Project clients keep their existing owner and client ID. A client with no
-- project may instead belong directly to an org or to the tenant.
ALTER TABLE apps
    ALTER COLUMN project_id DROP NOT NULL,
    ADD COLUMN org_id TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    ADD CONSTRAINT apps_single_owner CHECK (project_id IS NULL OR org_id IS NULL);

CREATE INDEX apps_org_id ON apps (org_id) WHERE org_id IS NOT NULL;

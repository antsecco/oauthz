-- Dynamic client registration (RFC 7591/7592).
-- An initial access token lets its holder register apps in one project.
CREATE TABLE registration_tokens (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    project_id    TEXT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    token_hash    BYTEA NOT NULL UNIQUE,
    expires_at    TIMESTAMPTZ,
    max_uses      INTEGER CHECK (max_uses IS NULL OR max_uses > 0),
    uses          INTEGER NOT NULL DEFAULT 0,
    last_used_at  TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    created_by    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX registration_tokens_project ON registration_tokens (tenant_id, project_id);

-- A registered app is managed with its registration access token (stored
-- hashed); registered_with names the initial access token used.
ALTER TABLE apps ADD COLUMN registration_token_hash BYTEA UNIQUE;
ALTER TABLE apps ADD COLUMN registered_with TEXT;

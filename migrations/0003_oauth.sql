-- OAuth 2.1 / OIDC runtime state: authorization codes, login flows,
-- revocation bookkeeping.

ALTER TABLE sessions ADD COLUMN revoked_at TIMESTAMPTZ;

ALTER TABLE refresh_tokens
    ADD COLUMN revoked_at TIMESTAMPTZ,
    ADD COLUMN auth_time  TIMESTAMPTZ,
    ADD COLUMN amr        TEXT[] NOT NULL DEFAULT '{}';

-- Single-use authorization codes (stored hashed). `family_id` and
-- `access_jti` record what was issued so a replayed code can revoke it.
CREATE TABLE authorization_codes (
    code_hash       BYTEA PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    app_id          TEXT NOT NULL REFERENCES apps (id) ON DELETE CASCADE,
    user_id         TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    session_id      TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    org_id          TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    redirect_uri    TEXT NOT NULL,
    scopes          TEXT[] NOT NULL,
    nonce           TEXT,
    code_challenge  TEXT NOT NULL,
    auth_time       TIMESTAMPTZ NOT NULL,
    amr             TEXT[] NOT NULL DEFAULT '{}',
    expires_at      TIMESTAMPTZ NOT NULL,
    consumed_at     TIMESTAMPTZ,
    family_id       TEXT,
    access_jti      TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- An interactive login started by /oauth/authorize. The browser that
-- started it holds a random binding token (cookie); only its hash is here.
CREATE TABLE login_flows (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    org_id        TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    binding_hash  BYTEA NOT NULL,
    request       JSONB NOT NULL,
    attempts      INT NOT NULL DEFAULT 0,
    completed_at  TIMESTAMPTZ,
    expires_at    TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Revoked JWT access tokens, kept until they would have expired anyway.
CREATE TABLE revoked_tokens (
    jti         TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX revoked_tokens_expiry ON revoked_tokens (expires_at);

-- OAuth clients act on their own behalf (client_credentials, token endpoint).
ALTER TABLE audit_events DROP CONSTRAINT audit_events_actor_type_check;
ALTER TABLE audit_events ADD CONSTRAINT audit_events_actor_type_check
    CHECK (actor_type IN ('user', 'sa', 'app', 'system', 'anonymous'));

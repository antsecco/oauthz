-- ---------------------------------------------------------------------------
-- Custom roles
-- ---------------------------------------------------------------------------

-- A named bundle of built-in permissions on one scope object (the tenant or
-- an org). The grants themselves are relation tuples
-- (`<scope>#<permission>@role:<id>#assignee`) and so are the assignments
-- (`role:<id>#assignee@user:<id>`); this table holds the metadata.
CREATE TABLE roles (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    -- NULL: a tenant-wide role.
    org_id       TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    key          TEXT NOT NULL,
    name         TEXT NOT NULL,
    description  TEXT,
    permissions  TEXT[] NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX roles_key ON roles (tenant_id, COALESCE(org_id, ''), key);

-- ---------------------------------------------------------------------------
-- Impersonation
-- ---------------------------------------------------------------------------

-- One impersonation: who (the actor, possibly a super admin from the default
-- tenant) acts as which user of `tenant_id`, why, and for how long. It starts
-- with a single-use ticket that is exchanged for a browser session on the
-- target tenant's host.
CREATE TABLE impersonations (
    id                TEXT PRIMARY KEY,
    tenant_id         TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    target_user_id    TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    actor_tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    actor_id          TEXT NOT NULL,
    actor_session_id  TEXT,
    -- Display data captured at start, for banners and audit.
    actor_name        TEXT,
    actor_email       TEXT,
    -- How the permission was held: 'platform', 'tenant' or 'org'.
    via               TEXT NOT NULL CHECK (via IN ('platform', 'tenant', 'org')),
    via_org_id        TEXT,
    reason            TEXT NOT NULL,
    return_url        TEXT,
    ticket_hash       BYTEA UNIQUE,
    ticket_expires_at TIMESTAMPTZ NOT NULL,
    session_id        TEXT REFERENCES sessions (id) ON DELETE SET NULL,
    expires_at        TIMESTAMPTZ NOT NULL,
    started_at        TIMESTAMPTZ,
    ended_at          TIMESTAMPTZ,
    end_reason        TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX impersonations_target ON impersonations (tenant_id, target_user_id, created_at DESC);
CREATE INDEX impersonations_actor ON impersonations (actor_id, created_at DESC);
CREATE INDEX impersonations_session ON impersonations (session_id) WHERE session_id IS NOT NULL;

ALTER TABLE sessions ADD COLUMN impersonation_id TEXT REFERENCES impersonations (id) ON DELETE CASCADE;

-- Every event recorded while impersonating names the real person.
ALTER TABLE audit_events ADD COLUMN impersonator_id TEXT;
CREATE INDEX audit_tenant_impersonator ON audit_events (tenant_id, impersonator_id, seq DESC) WHERE impersonator_id IS NOT NULL;

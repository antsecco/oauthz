-- oauthz initial schema.
-- All ids are zids (TEXT, e.g. 'zid:eu1:org:01j…'). Every tenant-owned table
-- carries tenant_id, and every unique constraint is scoped by it.

CREATE EXTENSION IF NOT EXISTS citext;

-- ---------------------------------------------------------------------------
-- Tenancy
-- ---------------------------------------------------------------------------

CREATE TABLE tenants (
    id          TEXT PRIMARY KEY,
    slug        TEXT NOT NULL UNIQUE,
    name        TEXT NOT NULL,
    is_default  BOOLEAN NOT NULL DEFAULT FALSE,
    branding    JSONB NOT NULL DEFAULT '{}',
    settings    JSONB NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Exactly one default tenant.
CREATE UNIQUE INDEX tenants_one_default ON tenants (is_default) WHERE is_default;

CREATE TABLE orgs (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    parent_id   TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    slug        TEXT NOT NULL,
    name        TEXT NOT NULL,
    -- Root→parent ancestor ids (materialized path) for subtree queries.
    ancestors   TEXT[] NOT NULL DEFAULT '{}',
    branding    JSONB NOT NULL DEFAULT '{}',
    policy      JSONB NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX orgs_slug_root ON orgs (tenant_id, slug) WHERE parent_id IS NULL;
CREATE UNIQUE INDEX orgs_slug_child ON orgs (parent_id, slug) WHERE parent_id IS NOT NULL;
CREATE INDEX orgs_ancestors ON orgs USING GIN (ancestors);

CREATE TABLE domains (
    id                  TEXT PRIMARY KEY,
    tenant_id           TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    org_id              TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    hostname            TEXT NOT NULL UNIQUE CHECK (hostname = lower(hostname)),
    status              TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified', 'failed')),
    verification_token  TEXT NOT NULL,
    is_primary          BOOLEAN NOT NULL DEFAULT FALSE,
    verified_at         TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE teams (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    org_id      TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    slug        TEXT NOT NULL,
    name        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, slug)
);

CREATE TABLE projects (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    org_id      TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    slug        TEXT NOT NULL,
    name        TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, slug)
);

-- ---------------------------------------------------------------------------
-- Principals
-- ---------------------------------------------------------------------------

CREATE TABLE users (
    id              TEXT PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    username        CITEXT,
    email           CITEXT,
    email_verified  BOOLEAN NOT NULL DEFAULT FALSE,
    phone           TEXT,
    phone_verified  BOOLEAN NOT NULL DEFAULT FALSE,
    display_name    TEXT,
    given_name      TEXT,
    family_name     TEXT,
    locale          TEXT,
    picture         TEXT,
    state           TEXT NOT NULL DEFAULT 'active' CHECK (state IN ('active', 'locked', 'disabled', 'pending')),
    metadata        JSONB NOT NULL DEFAULT '{}',
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
-- Users are unique per tenant.
CREATE UNIQUE INDEX users_username ON users (tenant_id, username) WHERE username IS NOT NULL;
CREATE UNIQUE INDEX users_email ON users (tenant_id, email) WHERE email IS NOT NULL AND email_verified;

CREATE TABLE service_accounts (
    id          TEXT PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    org_id      TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    name        TEXT NOT NULL,
    description TEXT,
    disabled    BOOLEAN NOT NULL DEFAULT FALSE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Login credentials (password hash, passkeys, TOTP secrets, recovery codes).
CREATE TABLE credentials (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    kind         TEXT NOT NULL CHECK (kind IN ('password', 'passkey', 'totp', 'recovery_codes')),
    name         TEXT,
    -- Passkey credential id (base64url) for lookup during authentication.
    lookup_key   TEXT,
    -- Kind-specific data. Secrets are encrypted at the application layer.
    data         JSONB NOT NULL,
    last_used_at TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX credentials_user ON credentials (user_id, kind);
CREATE UNIQUE INDEX credentials_lookup ON credentials (tenant_id, kind, lookup_key) WHERE lookup_key IS NOT NULL;
CREATE UNIQUE INDEX credentials_one_password ON credentials (user_id) WHERE kind = 'password';

CREATE TABLE identity_providers (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    org_id        TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    kind          TEXT NOT NULL,
    name          TEXT NOT NULL,
    config        JSONB NOT NULL DEFAULT '{}',
    email_domains TEXT[] NOT NULL DEFAULT '{}',
    enabled       BOOLEAN NOT NULL DEFAULT TRUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Links between users and external identities (social/SSO accounts).
CREATE TABLE user_identities (
    tenant_id    TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    idp_id       TEXT NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    external_sub TEXT NOT NULL,
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    claims       JSONB NOT NULL DEFAULT '{}',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (idp_id, external_sub)
);
CREATE INDEX user_identities_user ON user_identities (user_id);

-- Org membership (roles/permissions themselves live in relation_tuples).
CREATE TABLE memberships (
    id             TEXT PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    org_id         TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    principal_type TEXT NOT NULL CHECK (principal_type IN ('user', 'sa')),
    principal_id   TEXT NOT NULL,
    source         TEXT NOT NULL DEFAULT 'manual' CHECK (source IN ('manual', 'invite', 'jit', 'scim', 'owner')),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, principal_id)
);
CREATE INDEX memberships_principal ON memberships (principal_id);

-- ---------------------------------------------------------------------------
-- OAuth / OIDC
-- ---------------------------------------------------------------------------

CREATE TABLE apps (
    id                         TEXT PRIMARY KEY,
    tenant_id                  TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    project_id                 TEXT NOT NULL REFERENCES projects (id) ON DELETE CASCADE,
    name                       TEXT NOT NULL,
    app_type                   TEXT NOT NULL CHECK (app_type IN ('web', 'spa', 'native', 'service', 'device')),
    client_secret_hash         BYTEA,
    redirect_uris              TEXT[] NOT NULL DEFAULT '{}',
    post_logout_redirect_uris  TEXT[] NOT NULL DEFAULT '{}',
    allowed_scopes             TEXT[] NOT NULL DEFAULT '{openid,profile,email}',
    grant_types                TEXT[] NOT NULL DEFAULT '{authorization_code,refresh_token}',
    allowed_orgs               TEXT[] NOT NULL DEFAULT '{}',
    settings                   JSONB NOT NULL DEFAULT '{}',
    created_at                 TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE personal_access_tokens (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    owner_type    TEXT NOT NULL CHECK (owner_type IN ('user', 'sa')),
    owner_id      TEXT NOT NULL,
    name          TEXT NOT NULL,
    token_hash    BYTEA NOT NULL UNIQUE,
    scopes        TEXT[] NOT NULL DEFAULT '{}',
    org_id        TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    expires_at    TIMESTAMPTZ,
    last_used_at  TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX pats_owner ON personal_access_tokens (owner_id);

CREATE TABLE signing_keys (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    alg          TEXT NOT NULL,
    -- Private key material, encrypted with the deployment master key.
    private_key  BYTEA NOT NULL,
    public_jwk   JSONB NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('next', 'active', 'retired')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    retire_after TIMESTAMPTZ
);
CREATE UNIQUE INDEX signing_keys_one_active ON signing_keys (tenant_id, alg) WHERE status = 'active';

CREATE TABLE sessions (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id       TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    token_hash    BYTEA NOT NULL UNIQUE,
    -- AuthEvent[]: method, idp_id, at.
    auth_events   JSONB NOT NULL DEFAULT '[]',
    user_agent    TEXT,
    ip            INET,
    expires_at    TIMESTAMPTZ NOT NULL,
    last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX sessions_user ON sessions (user_id);

CREATE TABLE refresh_tokens (
    token_hash    BYTEA PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    -- All tokens of one rotation chain share a family; reuse revokes it.
    family_id     TEXT NOT NULL,
    app_id        TEXT NOT NULL REFERENCES apps (id) ON DELETE CASCADE,
    subject_type  TEXT NOT NULL CHECK (subject_type IN ('user', 'sa')),
    subject_id    TEXT NOT NULL,
    session_id    TEXT REFERENCES sessions (id) ON DELETE CASCADE,
    org_id        TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    scopes        TEXT[] NOT NULL,
    used_at       TIMESTAMPTZ,
    expires_at    TIMESTAMPTZ NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX refresh_tokens_family ON refresh_tokens (family_id);

-- ---------------------------------------------------------------------------
-- Authorization (ReBAC)
-- ---------------------------------------------------------------------------

CREATE TABLE authz_schemas (
    tenant_id   TEXT PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
    -- Tenant extensions to the platform schema, in the schema DSL.
    source      TEXT NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE relation_tuples (
    tenant_id         TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    object_type       TEXT NOT NULL,
    object_id         TEXT NOT NULL,
    relation          TEXT NOT NULL,
    subject_type      TEXT NOT NULL,
    subject_id        TEXT NOT NULL,
    -- '' for concrete subjects (keeps the primary key simple).
    subject_relation  TEXT NOT NULL DEFAULT '',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, object_type, object_id, relation, subject_type, subject_id, subject_relation)
);
-- Reverse lookups (list_objects, "what can this user access").
CREATE INDEX relation_tuples_subject ON relation_tuples (tenant_id, subject_type, subject_id, subject_relation, relation);

-- ---------------------------------------------------------------------------
-- Audit
-- ---------------------------------------------------------------------------

CREATE TABLE audit_events (
    seq         BIGSERIAL PRIMARY KEY,
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    org_id      TEXT,
    actor_type  TEXT,
    actor_id    TEXT,
    action      TEXT NOT NULL,
    target_id   TEXT,
    ip          INET,
    data        JSONB NOT NULL DEFAULT '{}',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX audit_events_tenant_time ON audit_events (tenant_id, created_at DESC);

-- Protocol additions: private_key_jwt, DPoP, PAR, device authorization,
-- front-channel logout.

-- Client settings.
--   jwks: the client's public keys (a JWK set) for private_key_jwt.
--   token_endpoint_auth_method: client_secret_basic / client_secret_post /
--     private_key_jwt / none; NULL means the default for the app type.
--   require_dpop: tokens must be DPoP-bound (RFC 9449).
ALTER TABLE apps
    ADD COLUMN jwks                       JSONB,
    ADD COLUMN token_endpoint_auth_method TEXT CHECK (token_endpoint_auth_method IN
        ('client_secret_basic', 'client_secret_post', 'private_key_jwt', 'none')),
    ADD COLUMN frontchannel_logout_uri    TEXT,
    ADD COLUMN require_dpop               BOOLEAN NOT NULL DEFAULT false;

-- One-time JWT ids (client assertions, DPoP proofs) seen recently, so a
-- captured JWT cannot be replayed within its lifetime.
CREATE TABLE used_jtis (
    jti_hash   BYTEA PRIMARY KEY,
    expires_at TIMESTAMPTZ NOT NULL
);
CREATE INDEX used_jtis_expires ON used_jtis (expires_at);

-- DPoP-bound refresh tokens (public clients): the key thumbprint.
ALTER TABLE refresh_tokens ADD COLUMN dpop_jkt TEXT;

-- Pushed authorization requests (RFC 9126).
CREATE TABLE par_requests (
    request_uri_hash BYTEA PRIMARY KEY,
    tenant_id        TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    app_id           TEXT NOT NULL REFERENCES apps (id) ON DELETE CASCADE,
    params           JSONB NOT NULL,
    expires_at       TIMESTAMPTZ NOT NULL,
    used_at          TIMESTAMPTZ,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX par_requests_expires ON par_requests (expires_at);

-- Device authorization grant (RFC 8628).
CREATE TABLE device_codes (
    id               TEXT PRIMARY KEY,
    tenant_id        TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    app_id           TEXT NOT NULL REFERENCES apps (id) ON DELETE CASCADE,
    device_code_hash BYTEA NOT NULL UNIQUE,
    user_code        TEXT NOT NULL,
    scopes           TEXT[] NOT NULL,
    org_id           TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
    user_id          TEXT REFERENCES users (id) ON DELETE CASCADE,
    session_id       TEXT REFERENCES sessions (id) ON DELETE CASCADE,
    auth_time        TIMESTAMPTZ,
    amr              TEXT[] NOT NULL DEFAULT '{}',
    interval_secs    INT NOT NULL DEFAULT 5,
    last_polled_at   TIMESTAMPTZ,
    expires_at       TIMESTAMPTZ NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX device_codes_user_code ON device_codes (tenant_id, user_code) WHERE status = 'pending';
CREATE INDEX device_codes_expires ON device_codes (expires_at);

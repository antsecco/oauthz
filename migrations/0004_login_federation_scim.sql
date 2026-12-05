-- Multi-step login (MFA, passkeys, OTP, step-up), per-tenant delivery and
-- CAPTCHA providers, account lockout, federation (social / enterprise SSO),
-- SCIM provisioning, consent and logout notifications.

-- ---------------------------------------------------------------------------
-- Login flows become a small state machine
-- ---------------------------------------------------------------------------

ALTER TABLE login_flows
    -- 'authorize': started by /oauth/authorize (request = AuthRequest);
    -- 'local': first-party sign-in to the hosted UI (request = {return_to}).
    ADD COLUMN kind        TEXT NOT NULL DEFAULT 'authorize' CHECK (kind IN ('authorize', 'local')),
    -- The user identified by the first factor (or the step-up session's user).
    ADD COLUMN user_id     TEXT REFERENCES users (id) ON DELETE CASCADE,
    -- Authentication steps completed in this flow (AuthEvent[]).
    ADD COLUMN events      JSONB NOT NULL DEFAULT '[]',
    -- Step-up: the existing session that gains the new events on success.
    ADD COLUMN session_id  TEXT REFERENCES sessions (id) ON DELETE CASCADE,
    -- Ceremony state between two requests (passkey challenge, OTP challenge
    -- id, pending TOTP enrollment, federation). Secrets inside are sealed.
    ADD COLUMN state       JSONB NOT NULL DEFAULT '{}';

-- ---------------------------------------------------------------------------
-- Account lockout (exponential, see oauthz_logic::lockout)
-- ---------------------------------------------------------------------------

ALTER TABLE users
    ADD COLUMN failed_logins  INTEGER NOT NULL DEFAULT 0,
    ADD COLUMN locked_until   TIMESTAMPTZ,
    ADD COLUMN last_login_at  TIMESTAMPTZ;

-- Credentials can be pending (enrollment started, not yet confirmed).
ALTER TABLE credentials ADD COLUMN confirmed BOOLEAN NOT NULL DEFAULT TRUE;

ALTER TABLE otp_challenges ADD COLUMN flow_id TEXT REFERENCES login_flows (id) ON DELETE CASCADE;

-- ---------------------------------------------------------------------------
-- Per-tenant providers: email, SMS, CAPTCHA (sealed: they hold secrets)
-- ---------------------------------------------------------------------------

CREATE TABLE tenant_providers (
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    kind           TEXT NOT NULL CHECK (kind IN ('email', 'sms', 'captcha')),
    config_sealed  BYTEA NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, kind)
);

-- ---------------------------------------------------------------------------
-- Federation
-- ---------------------------------------------------------------------------

-- identity_providers.config holds the public part; the client secret is sealed.
ALTER TABLE identity_providers
    ADD COLUMN client_secret_sealed BYTEA,
    ADD COLUMN updated_at TIMESTAMPTZ NOT NULL DEFAULT now();

-- One outstanding redirect to an external IdP.
CREATE TABLE federation_states (
    state_hash     BYTEA PRIMARY KEY,
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    flow_id        TEXT NOT NULL REFERENCES login_flows (id) ON DELETE CASCADE,
    idp_id         TEXT NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    nonce          TEXT NOT NULL,
    pkce_verifier  TEXT NOT NULL,
    redirect_uri   TEXT NOT NULL,
    expires_at     TIMESTAMPTZ NOT NULL,
    consumed_at    TIMESTAMPTZ
);

-- ---------------------------------------------------------------------------
-- Applications: consent, logout notifications
-- ---------------------------------------------------------------------------

ALTER TABLE apps
    ADD COLUMN require_consent           BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN backchannel_logout_uri    TEXT,
    ADD COLUMN description               TEXT,
    ADD COLUMN updated_at                TIMESTAMPTZ NOT NULL DEFAULT now();

-- Scopes a user has granted to a client (OIDC consent).
CREATE TABLE consents (
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id     TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    app_id      TEXT NOT NULL REFERENCES apps (id) ON DELETE CASCADE,
    scopes      TEXT[] NOT NULL,
    granted_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (user_id, app_id)
);

-- Which clients obtained tokens through which session (back-channel logout).
CREATE TABLE session_clients (
    session_id  TEXT NOT NULL REFERENCES sessions (id) ON DELETE CASCADE,
    app_id      TEXT NOT NULL REFERENCES apps (id) ON DELETE CASCADE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (session_id, app_id)
);

-- ---------------------------------------------------------------------------
-- SCIM 2.0
-- ---------------------------------------------------------------------------

-- Bearer tokens for SCIM clients (an IdP pushing users into an org).
CREATE TABLE scim_tokens (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    org_id        TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    name          TEXT NOT NULL,
    token_hash    BYTEA NOT NULL UNIQUE,
    last_used_at  TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    created_by    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

ALTER TABLE users ADD COLUMN external_id TEXT;
CREATE UNIQUE INDEX users_external_id ON users (tenant_id, external_id) WHERE external_id IS NOT NULL;
ALTER TABLE teams ADD COLUMN external_id TEXT;
ALTER TABLE teams ADD COLUMN description TEXT;

-- ---------------------------------------------------------------------------
-- Housekeeping indexes for the purge worker
-- ---------------------------------------------------------------------------

CREATE INDEX login_flows_expiry ON login_flows (expires_at);
CREATE INDEX authorization_codes_expiry ON authorization_codes (expires_at);
CREATE INDEX sessions_expiry ON sessions (expires_at);
CREATE INDEX refresh_tokens_expiry ON refresh_tokens (expires_at);
CREATE INDEX otp_challenges_expiry ON otp_challenges (expires_at);
CREATE INDEX federation_states_expiry ON federation_states (expires_at);

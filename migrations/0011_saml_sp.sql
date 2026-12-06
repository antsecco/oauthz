-- SAML 2.0: this service provider's own key pair per IdP (signs
-- HTTP-Redirect messages, decrypts encrypted assertions), the IdP session
-- behind each local session (for Single Logout), and pending SP-initiated
-- logouts (see login/federation.rs).
ALTER TABLE identity_providers
    ADD COLUMN sp_key_sealed BYTEA,
    ADD COLUMN sp_certificate TEXT;

CREATE TABLE saml_sessions (
    id              BIGSERIAL PRIMARY KEY,
    tenant_id       TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    idp_id          TEXT NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    -- Set while the login flow is running, replaced by session_id when it
    -- completes.
    flow_id         TEXT REFERENCES login_flows (id) ON DELETE SET NULL,
    session_id      TEXT REFERENCES sessions (id) ON DELETE CASCADE,
    name_id         TEXT NOT NULL,
    name_id_format  TEXT,
    session_index   TEXT,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX saml_sessions_subject ON saml_sessions (tenant_id, idp_id, name_id);
CREATE INDEX saml_sessions_session ON saml_sessions (session_id);
CREATE INDEX saml_sessions_flow ON saml_sessions (flow_id);

CREATE TABLE saml_logouts (
    state_hash   BYTEA PRIMARY KEY,
    tenant_id    TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    idp_id       TEXT NOT NULL REFERENCES identity_providers (id) ON DELETE CASCADE,
    request_id   TEXT NOT NULL,
    next_url     TEXT,
    expires_at   TIMESTAMPTZ NOT NULL,
    consumed_at  TIMESTAMPTZ
);
CREATE INDEX saml_logouts_expiry ON saml_logouts (expires_at);

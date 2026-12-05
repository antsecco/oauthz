-- Audit as a first-class citizen, Actions v2 (targets/executions/deliveries),
-- authentication building blocks (OTP challenges), super-admin support.

-- ---------------------------------------------------------------------------
-- Audit
-- ---------------------------------------------------------------------------

DROP TABLE audit_events;

CREATE TABLE audit_events (
    seq            BIGSERIAL PRIMARY KEY,
    id             TEXT NOT NULL UNIQUE,            -- zid:…:event:…
    tenant_id      TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    org_id         TEXT,
    -- Dotted event type from the catalog, e.g. 'org.created', 'session.login_failed'.
    event_type     TEXT NOT NULL,
    -- Who did it.
    actor_type     TEXT NOT NULL CHECK (actor_type IN ('user', 'sa', 'system', 'anonymous')),
    actor_id       TEXT,
    -- Authentication used by the actor (e.g. the PAT id or session id).
    actor_cred_id  TEXT,
    -- What it was done to.
    resource_type  TEXT,
    resource_id    TEXT,
    -- Request context.
    request_id     TEXT,
    ip             INET,
    user_agent     TEXT,
    -- Event payload (new state / changed fields).
    data           JSONB NOT NULL DEFAULT '{}',
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX audit_tenant_seq ON audit_events (tenant_id, seq DESC);
CREATE INDEX audit_tenant_type ON audit_events (tenant_id, event_type, seq DESC);
CREATE INDEX audit_tenant_resource ON audit_events (tenant_id, resource_id, seq DESC);
CREATE INDEX audit_tenant_actor ON audit_events (tenant_id, actor_id, seq DESC);
CREATE INDEX audit_tenant_org ON audit_events (tenant_id, org_id, seq DESC) WHERE org_id IS NOT NULL;

-- Append-only: rows can be inserted, never changed. Deletion is only allowed
-- through retention (which sets oauthz.audit_retention = 'on' for its
-- transaction) or by cascading tenant deletion.
CREATE FUNCTION audit_events_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' THEN
        RAISE EXCEPTION 'audit_events is append-only';
    END IF;
    IF current_setting('oauthz.audit_retention', true) IS DISTINCT FROM 'on'
       AND pg_trigger_depth() = 1
       AND EXISTS (SELECT 1 FROM tenants WHERE id = OLD.tenant_id) THEN
        RAISE EXCEPTION 'audit_events is append-only (use retention)';
    END IF;
    RETURN OLD;
END $$;
CREATE TRIGGER audit_events_no_update BEFORE UPDATE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_immutable();
CREATE TRIGGER audit_events_no_delete BEFORE DELETE ON audit_events
    FOR EACH ROW EXECUTE FUNCTION audit_events_immutable();

-- ---------------------------------------------------------------------------
-- Actions v2
-- ---------------------------------------------------------------------------

CREATE TABLE action_targets (
    id                  TEXT PRIMARY KEY,
    tenant_id           TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    name                TEXT NOT NULL,
    -- webhook: wait for 2xx, body ignored; call: wait, body is used;
    -- async: fire and forget.
    target_type         TEXT NOT NULL CHECK (target_type IN ('webhook', 'call', 'async')),
    endpoint            TEXT NOT NULL,
    timeout_ms          INTEGER NOT NULL DEFAULT 10000 CHECK (timeout_ms BETWEEN 100 AND 60000),
    interrupt_on_error  BOOLEAN NOT NULL DEFAULT FALSE,
    -- HMAC signing key, sealed with the deployment master key.
    signing_key_sealed  BYTEA NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (tenant_id, name)
);

-- Condition → ordered list of targets.
-- condition examples: 'event:org.created', 'event:org.*', 'event:*',
-- 'function:pre_access_token', 'request:orgs.create', 'response:*'.
CREATE TABLE action_executions (
    tenant_id   TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    condition   TEXT NOT NULL,
    target_ids  TEXT[] NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (tenant_id, condition)
);

-- Transactional outbox for event-triggered targets.
CREATE TABLE action_deliveries (
    id               BIGSERIAL PRIMARY KEY,
    tenant_id        TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    target_id        TEXT NOT NULL REFERENCES action_targets (id) ON DELETE CASCADE,
    event_id         TEXT NOT NULL,
    payload          JSONB NOT NULL,
    status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'succeeded', 'failed')),
    attempts         INTEGER NOT NULL DEFAULT 0,
    next_attempt_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_error       TEXT,
    last_status      INTEGER,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    completed_at     TIMESTAMPTZ
);
CREATE INDEX action_deliveries_due ON action_deliveries (next_attempt_at) WHERE status = 'pending';
CREATE INDEX action_deliveries_target ON action_deliveries (target_id, id DESC);

-- ---------------------------------------------------------------------------
-- Authentication building blocks
-- ---------------------------------------------------------------------------

-- One-time codes sent by email or SMS (login, verification, recovery).
CREATE TABLE otp_challenges (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id       TEXT REFERENCES users (id) ON DELETE CASCADE,
    channel       TEXT NOT NULL CHECK (channel IN ('email', 'sms')),
    purpose       TEXT NOT NULL,
    destination   TEXT NOT NULL,
    code_hash     BYTEA NOT NULL,
    attempts      INTEGER NOT NULL DEFAULT 0,
    max_attempts  INTEGER NOT NULL DEFAULT 5,
    expires_at    TIMESTAMPTZ NOT NULL,
    consumed_at   TIMESTAMPTZ,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX otp_challenges_user ON otp_challenges (user_id, created_at DESC);

-- TOTP replay protection: the last accepted time step per credential.
ALTER TABLE credentials ADD COLUMN totp_last_step BIGINT;

-- PAT owners may be service accounts created during bootstrap; also record
-- who created a token.
ALTER TABLE personal_access_tokens ADD COLUMN created_by TEXT;

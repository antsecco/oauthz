-- Client-initiated backchannel authentication (OpenID Connect CIBA Core 1.0).
--   backchannel_token_delivery_mode: poll (the client polls the token
--     endpoint) or ping (it is also told at its notification endpoint once
--     the user has decided). Push mode is not offered.
--   backchannel_user_notification: how the user hears of a request:
--     email, sms, or actions (only the audited event, which an Actions
--     execution can deliver to the tenant's own channel).
ALTER TABLE apps
    ADD COLUMN backchannel_token_delivery_mode TEXT CHECK (backchannel_token_delivery_mode IN ('poll', 'ping')),
    ADD COLUMN backchannel_client_notification_endpoint TEXT,
    ADD COLUMN backchannel_user_notification TEXT NOT NULL DEFAULT 'email'
        CHECK (backchannel_user_notification IN ('email', 'sms', 'actions'));

CREATE TABLE backchannel_requests (
    id                  TEXT PRIMARY KEY,
    tenant_id           TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    app_id              TEXT NOT NULL REFERENCES apps (id) ON DELETE CASCADE,
    -- The client's handle on the request, stored hashed like other codes.
    auth_req_id_hash    BYTEA NOT NULL UNIQUE,
    -- The user the client named: only they may decide.
    user_id             TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    scopes              TEXT[] NOT NULL,
    org_id              TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    binding_message     TEXT,
    -- Ping mode: what the callback needs, sealed under the master key
    -- ("backchannel_request:<id>"): JSON {"auth_req_id", "client_notification_token"}.
    ping_sealed         BYTEA,
    status              TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
    session_id          TEXT REFERENCES sessions (id) ON DELETE CASCADE,
    auth_time           TIMESTAMPTZ,
    amr                 TEXT[] NOT NULL DEFAULT '{}',
    interval_secs       INT NOT NULL DEFAULT 5,
    last_polled_at      TIMESTAMPTZ,
    expires_at          TIMESTAMPTZ NOT NULL,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX backchannel_requests_user ON backchannel_requests (tenant_id, user_id) WHERE status = 'pending';
CREATE INDEX backchannel_requests_expires ON backchannel_requests (expires_at);

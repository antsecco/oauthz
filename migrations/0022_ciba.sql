-- Client-initiated backchannel authentication (OpenID CIBA Core 1.0).
--
-- An app registered for the CIBA grant says how it learns that the user
-- decided: by polling the token endpoint (poll), or by a call to its
-- notification endpoint (ping).
ALTER TABLE apps
    ADD COLUMN backchannel_token_delivery_mode TEXT CHECK (backchannel_token_delivery_mode IN ('poll', 'ping')),
    ADD COLUMN backchannel_client_notification_endpoint TEXT;

-- A backchannel authentication request: the app named a user, who is asked
-- (by email, SMS or an Actions webhook) to approve it on the hosted UI.
-- `id` is the handle in the approval link; the app's `auth_req_id` is
-- stored hashed. For ping clients, `ping_sealed` holds the auth_req_id and
-- the client's notification token, sealed with the master key.
CREATE TABLE ciba_requests (
    id               TEXT PRIMARY KEY,
    tenant_id        TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    app_id           TEXT NOT NULL REFERENCES apps (id) ON DELETE CASCADE,
    auth_req_id_hash BYTEA NOT NULL UNIQUE,
    user_id          TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    scopes           TEXT[] NOT NULL,
    org_id           TEXT REFERENCES orgs (id) ON DELETE CASCADE,
    binding_message  TEXT,
    status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'denied', 'consumed')),
    session_id       TEXT REFERENCES sessions (id) ON DELETE CASCADE,
    auth_time        TIMESTAMPTZ,
    amr              TEXT[] NOT NULL DEFAULT '{}',
    interval_secs    INT NOT NULL,
    last_polled_at   TIMESTAMPTZ,
    ping_sealed      BYTEA,
    announced        BOOLEAN NOT NULL DEFAULT false,
    expires_at       TIMESTAMPTZ NOT NULL,
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX ciba_requests_pending ON ciba_requests (tenant_id, user_id, app_id) WHERE status = 'pending';
CREATE INDEX ciba_requests_expires ON ciba_requests (expires_at);

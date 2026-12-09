-- Known devices: browsers a user has signed in from, recognised by a
-- long-lived random cookie of which only the SHA-256 hash is stored. They
-- feed the sign-in risk signals (new device, new network) and the
-- "new sign-in" email.

CREATE TABLE known_devices (
    id           TEXT PRIMARY KEY,
    tenant_id    TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    user_id      TEXT NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    cookie_hash  BYTEA NOT NULL,
    -- The IPv4 /24 or IPv6 /48 of the last sign-in (oauthz_logic::risk::network).
    network      TEXT,
    user_agent   TEXT,
    first_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (user_id, cookie_hash)
);
CREATE INDEX known_devices_user ON known_devices (tenant_id, user_id);

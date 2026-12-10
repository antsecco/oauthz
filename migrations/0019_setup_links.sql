-- Self-service setup links: a time-limited link that lets a customer's IT
-- admin, who has no account here, configure one org's identity provider
-- and create its SCIM tokens. The link reserves the IdP's id so that the
-- SAML service-provider entity ID is known before the IdP exists.
CREATE TABLE setup_links (
    id            TEXT PRIMARY KEY,
    tenant_id     TEXT NOT NULL REFERENCES tenants (id) ON DELETE CASCADE,
    org_id        TEXT NOT NULL REFERENCES orgs (id) ON DELETE CASCADE,
    idp_id        TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL,
    allow_sso     BOOLEAN NOT NULL,
    allow_scim    BOOLEAN NOT NULL,
    token_hash    BYTEA NOT NULL UNIQUE,
    expires_at    TIMESTAMPTZ NOT NULL,
    last_used_at  TIMESTAMPTZ,
    revoked_at    TIMESTAMPTZ,
    created_by    TEXT,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CHECK (allow_sso OR allow_scim)
);
CREATE INDEX setup_links_org ON setup_links (tenant_id, org_id);

-- SCIM tokens created through a setup link, which the link may list and
-- revoke (and no others).
ALTER TABLE scim_tokens ADD COLUMN setup_link_id TEXT REFERENCES setup_links (id) ON DELETE SET NULL;

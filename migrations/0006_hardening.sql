-- Production hardening: send throttling, session idle timeout, audit chain,
-- per-tenant settings.

-- Per-destination code throttling (across tenants as well).
CREATE INDEX otp_challenges_destination ON otp_challenges (lower(destination), created_at DESC);

-- Idle timeout, fixed when the session is created (tenant setting).
ALTER TABLE sessions ADD COLUMN idle_timeout_secs INT;

-- Tamper evidence: every audit event is chained to the previous event of
-- its tenant. hash = sha256(prev_hash || canonical JSON of the stored
-- columns), computed in SQL from the stored values so verification sees
-- exactly what was hashed. Events written before this migration have no
-- hash; retention purges cut the chain's start, which is expected.
ALTER TABLE audit_events ADD COLUMN prev_hash BYTEA, ADD COLUMN hash BYTEA;

CREATE FUNCTION audit_event_digest(
    prev BYTEA, id TEXT, tenant_id TEXT, org_id TEXT, event_type TEXT, actor_type TEXT, actor_id TEXT,
    actor_cred_id TEXT, resource_type TEXT, resource_id TEXT, request_id TEXT, ip INET, user_agent TEXT,
    data JSONB, impersonator_id TEXT, created_at TIMESTAMPTZ
) RETURNS BYTEA LANGUAGE sql IMMUTABLE AS $$
    SELECT sha256(coalesce(prev, '\x'::bytea) || convert_to(json_build_array(
        id, tenant_id, org_id, event_type, actor_type, actor_id, actor_cred_id, resource_type, resource_id,
        request_id, ip::text, user_agent, data, impersonator_id,
        (extract(epoch FROM created_at) * 1000000)::bigint
    )::text, 'UTF8'))
$$;

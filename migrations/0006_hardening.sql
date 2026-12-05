-- Production hardening: send throttling, session idle timeout, audit chain,
-- per-tenant settings.

-- Per-destination code throttling (across tenants as well).
CREATE INDEX otp_challenges_destination ON otp_challenges (lower(destination), created_at DESC);

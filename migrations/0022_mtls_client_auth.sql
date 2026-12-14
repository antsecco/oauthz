-- Mutual-TLS client authentication and certificate-bound tokens (RFC 8705).
--   tls_client_auth: the client's certificate chains to a trusted CA and
--     its subject matches the registered one (tls_client_auth_kind names
--     the field: subject_dn, san_dns, san_uri, san_ip or san_email).
--   self_signed_tls_client_auth: the certificate is one in the app's jwks.
--   tls_client_certificate_bound_access_tokens: tokens carry cnf.x5t#S256.
ALTER TABLE apps DROP CONSTRAINT apps_token_endpoint_auth_method_check;
ALTER TABLE apps
    ADD CONSTRAINT apps_token_endpoint_auth_method_check CHECK (token_endpoint_auth_method IN
        ('client_secret_basic', 'client_secret_post', 'private_key_jwt', 'tls_client_auth', 'self_signed_tls_client_auth', 'none')),
    ADD COLUMN tls_client_auth_kind  TEXT CHECK (tls_client_auth_kind IN ('subject_dn', 'san_dns', 'san_uri', 'san_ip', 'san_email')),
    ADD COLUMN tls_client_auth_value TEXT,
    ADD COLUMN tls_client_certificate_bound_access_tokens BOOLEAN NOT NULL DEFAULT false,
    ADD CONSTRAINT apps_tls_client_auth_subject CHECK ((tls_client_auth_kind IS NULL) = (tls_client_auth_value IS NULL));

-- Certificate-bound refresh tokens (public clients): the certificate's
-- SHA-256 thumbprint.
ALTER TABLE refresh_tokens ADD COLUMN x5t_s256 TEXT;

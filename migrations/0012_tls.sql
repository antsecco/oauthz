-- Built-in TLS with ACME (see crates/server/src/tls.rs).

-- The ACME account per directory URL; its credentials (account key) sealed.
CREATE TABLE acme_accounts (
    directory          TEXT PRIMARY KEY,
    credentials_sealed BYTEA NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Issued certificates, shared by every instance. The private key is sealed.
CREATE TABLE tls_certificates (
    host       TEXT PRIMARY KEY,
    chain_pem  TEXT NOT NULL,
    key_sealed BYTEA NOT NULL,
    not_after  TIMESTAMPTZ NOT NULL,
    issued_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- TLS-ALPN-01 challenge certificates while an order is pending, so any
-- instance can answer the CA's validation connection.
CREATE TABLE acme_challenges (
    host       TEXT PRIMARY KEY,
    cert_der   BYTEA NOT NULL,
    key_sealed BYTEA NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL
);

-- One issuance per host at a time across instances, with backoff after
-- failures: a lease is taken only once `until` has passed.
CREATE TABLE acme_leases (
    host       TEXT PRIMARY KEY,
    until      TIMESTAMPTZ NOT NULL,
    failures   INT NOT NULL DEFAULT 0,
    last_error TEXT
);

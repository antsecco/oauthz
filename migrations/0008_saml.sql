-- SAML 2.0 identity providers: the ACS stores the verified identity on the
-- federation state, to be picked up by the browser that started the flow
-- through a second single-use token (see login/federation.rs).
ALTER TABLE federation_states
    ADD COLUMN saml_result JSONB,
    ADD COLUMN continue_hash BYTEA UNIQUE;

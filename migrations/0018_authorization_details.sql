-- Rich Authorization Requests (RFC 9396): the authorization_details a code
-- or refresh token carries, and the detail types each app may request
-- (RFC 9396 §10 client metadata). The types themselves are declared in the
-- tenant's settings.
ALTER TABLE authorization_codes ADD COLUMN authorization_details JSONB NOT NULL DEFAULT '[]';
ALTER TABLE refresh_tokens ADD COLUMN authorization_details JSONB NOT NULL DEFAULT '[]';
ALTER TABLE apps ADD COLUMN authorization_details_types TEXT[] NOT NULL DEFAULT '{}';

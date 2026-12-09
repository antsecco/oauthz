-- require_signed_request_object: authorization requests must come in a
-- request object signed with one of the app's registered keys (RFC 9101 §10.5).
ALTER TABLE apps ADD COLUMN require_signed_request_object BOOLEAN NOT NULL DEFAULT false;

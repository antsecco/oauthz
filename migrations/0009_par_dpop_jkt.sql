-- require_par: the client must use pushed authorization requests (RFC 9126 §6).
-- authorization_codes.dpop_jkt: the code is bound to a DPoP key (RFC 9449 §10).
ALTER TABLE apps ADD COLUMN require_par BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE authorization_codes ADD COLUMN dpop_jkt TEXT;

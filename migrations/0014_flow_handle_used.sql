-- Set once a custom login page's flow handle has driven the flow: whoever
-- holds the handle may have chosen the account, so the browser holding the
-- binding cookie must confirm it before any completion.
ALTER TABLE login_flows ADD COLUMN handle_used BOOLEAN NOT NULL DEFAULT false;

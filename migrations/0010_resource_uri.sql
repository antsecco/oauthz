-- resource_uri: the app's RFC 8707 resource indicator. A token request with
-- `resource` set to it gets an access token whose `aud` is that URI.
ALTER TABLE apps ADD COLUMN resource_uri TEXT;
CREATE UNIQUE INDEX apps_resource_uri ON apps (tenant_id, resource_uri) WHERE resource_uri IS NOT NULL;

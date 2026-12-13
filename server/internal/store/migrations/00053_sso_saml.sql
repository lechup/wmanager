-- SSO through SAML (v1.3, requirement 20b; docs/v1.3.md "20 SSO for the panel", trial 40): a connection is OIDC's (its
-- issuer's discovery, its client) or SAML's (decided 2026-12-13): the identity provider's metadata as pasted, or read
-- from its address when the connection is saved or its administrators ask (never by itself, so nobody changes its keys
-- unseen), its entity id the connection's issuer (Authentik's is "authentik" by default, not an address); the e-mail
-- from an attribute or the NameID, the groups from the attribute groups_claim names, and the AuthnContextClassRef
-- values that prove the provider's second factor in mfa_acr. Each SAML connection has a key of the panel's own, made
-- when it is saved, to sign its requests and to decrypt the assertions encrypted to it: the server's only.

-- +goose Up
ALTER TABLE sso_connections ADD COLUMN kind text NOT NULL DEFAULT 'oidc' CHECK (kind IN ('oidc', 'saml'));
ALTER TABLE sso_connections ALTER COLUMN client_id DROP NOT NULL, ALTER COLUMN client_secret DROP NOT NULL;
ALTER TABLE sso_connections DROP CONSTRAINT sso_connections_issuer_check;
ALTER TABLE sso_connections ADD CONSTRAINT sso_connections_issuer_check
    CHECK (length(issuer) BETWEEN 1 AND 500 AND (kind = 'saml' OR issuer LIKE 'https://%'));
ALTER TABLE sso_connections
    ADD COLUMN saml_metadata     text CHECK (length(saml_metadata) BETWEEN 1 AND 1048576),
    ADD COLUMN saml_metadata_url text CHECK (saml_metadata_url LIKE 'https://%' AND length(saml_metadata_url) <= 500),
    ADD COLUMN saml_read_at      timestamptz,
    ADD COLUMN email_attribute   text CHECK (length(email_attribute) BETWEEN 1 AND 200); -- NULL: the NameID
ALTER TABLE sso_connections ADD CONSTRAINT sso_connections_kind_fields CHECK (
    (kind = 'oidc' AND client_id IS NOT NULL AND client_secret IS NOT NULL AND saml_metadata IS NULL)
    OR (kind = 'saml' AND client_id IS NULL AND client_secret IS NULL AND saml_metadata IS NOT NULL AND saml_read_at IS NOT NULL));

CREATE TABLE sso_saml_keys (
    connection_id uuid PRIMARY KEY REFERENCES sso_connections ON DELETE CASCADE,
    key           bytea NOT NULL, -- PKCS #8, an RSA key
    cert          bytea NOT NULL, -- its self-signed certificate, DER
    made_at       timestamptz NOT NULL
);
ALTER TABLE sso_saml_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_saml_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_saml_keys_system ON sso_saml_keys TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, DELETE ON sso_saml_keys TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON sso_saml_keys FROM wmanager_runtime;
DROP TABLE sso_saml_keys;
DELETE FROM sso_connections WHERE kind = 'saml';
ALTER TABLE sso_connections DROP CONSTRAINT sso_connections_kind_fields;
ALTER TABLE sso_connections DROP COLUMN email_attribute, DROP COLUMN saml_read_at, DROP COLUMN saml_metadata_url, DROP COLUMN saml_metadata;
ALTER TABLE sso_connections DROP CONSTRAINT sso_connections_issuer_check;
ALTER TABLE sso_connections ADD CONSTRAINT sso_connections_issuer_check CHECK (issuer LIKE 'https://%' AND length(issuer) BETWEEN 9 AND 500);
ALTER TABLE sso_connections ALTER COLUMN client_id SET NOT NULL, ALTER COLUMN client_secret SET NOT NULL;
ALTER TABLE sso_connections DROP COLUMN kind;

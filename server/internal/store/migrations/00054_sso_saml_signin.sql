-- The sign-in through a SAML connection (v1.3, requirement 20b, its second part; docs/v1.3.md "20 SSO for the
-- panel", trial 40). Its flow is sso_flows', the request's ID in its nonce (the response must answer it), no PKCE
-- verifier. Each assertion is taken once: its ID kept until it is past its time (crewjam/saml keeps none).

-- +goose Up
CREATE TABLE sso_saml_assertions (
    id_hash    bytea PRIMARY KEY, -- SHA-256 of the connection's id and the assertion's ID
    expires_at timestamptz NOT NULL
);
CREATE INDEX sso_saml_assertions_expires ON sso_saml_assertions (expires_at);
ALTER TABLE sso_saml_assertions ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_saml_assertions FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_saml_assertions_system ON sso_saml_assertions TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, DELETE ON sso_saml_assertions TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON sso_saml_assertions FROM wmanager_runtime;
DROP TABLE sso_saml_assertions;

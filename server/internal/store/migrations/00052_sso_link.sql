-- An account of the panel's own (a password and a second factor, e.g. from an invitation) linked to SSO (v1.3,
-- requirement 20a; docs/v1.3.md "20 SSO for the panel"): by the account itself, signed in, signing in once through
-- the connection of its e-mail's domain; or by the server's owner, a consent to link it at its next sign-in through
-- that connection, for 7 days. Linked, it signs in only through the provider: its password, TOTP and recovery codes
-- go. A provider claiming an e-mail takes no account over without either.

-- +goose Up
ALTER TABLE sso_flows ADD COLUMN link_account uuid REFERENCES accounts ON DELETE CASCADE; -- a link, by this account

CREATE TABLE sso_link_consents (
    account_id    uuid PRIMARY KEY REFERENCES accounts ON DELETE CASCADE,
    connection_id uuid NOT NULL REFERENCES sso_connections ON DELETE CASCADE,
    issuer        text NOT NULL, -- the connection's then: another provider since takes no account by it
    given_by      uuid REFERENCES accounts ON DELETE SET NULL,
    given_at      timestamptz NOT NULL,
    expires_at    timestamptz NOT NULL
);
ALTER TABLE sso_link_consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_link_consents FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_link_consents_system ON sso_link_consents TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON sso_link_consents TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON sso_link_consents FROM wmanager_runtime;
DROP TABLE sso_link_consents;
ALTER TABLE sso_flows DROP COLUMN link_account;

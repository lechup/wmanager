-- The sign-in through SSO's connections (v1.3, requirement 20a; docs/v1.3.md "20 SSO for the panel"): an account
-- comes from its provider, identified by the connection, the issuer and the provider's subject (never by the e-mail
-- alone), without a password; its memberships set by a connection's mapping are that connection's (set again at each
-- sign-in), those set by hand stay; a session from SSO names its connection (removed with it) and the provider's time
-- of the sign-in; a sign-in under way is kept by the server (the panel's cookie is SameSite=Strict, so it can't carry it
-- across the provider), one-shot, for 10 minutes.

-- +goose Up
ALTER TABLE accounts ADD COLUMN sso boolean NOT NULL DEFAULT false;              -- made by SSO: no password, no setup link
ALTER TABLE accounts ADD COLUMN sso_connection uuid REFERENCES sso_connections ON DELETE SET NULL;

CREATE TABLE sso_identities (
    connection_id uuid NOT NULL REFERENCES sso_connections ON DELETE CASCADE,
    issuer        text NOT NULL,   -- the connection's then: another issuer is another provider, its subjects others
    subject       text NOT NULL CHECK (length(subject) BETWEEN 1 AND 255),
    account_id    uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    created_at    timestamptz NOT NULL,
    PRIMARY KEY (connection_id, issuer, subject)
);
CREATE INDEX sso_identities_account ON sso_identities (account_id);

-- NULL: set by hand; a connection: set by its mapping, at each sign-in
ALTER TABLE memberships ADD COLUMN sso_connection uuid REFERENCES sso_connections ON DELETE SET NULL;

ALTER TABLE sessions ADD COLUMN sso_connection uuid REFERENCES sso_connections ON DELETE CASCADE;
ALTER TABLE sessions ADD COLUMN auth_time timestamptz;  -- the provider's time of the sign-in (auth_time, else the token's)

CREATE TABLE sso_flows (
    state_hash    bytea PRIMARY KEY,
    connection_id uuid NOT NULL REFERENCES sso_connections ON DELETE CASCADE,
    issuer        text NOT NULL,   -- the connection's when it started: another since is refused
    nonce         text NOT NULL,
    verifier      text NOT NULL,   -- PKCE's
    fresh         boolean NOT NULL, -- a fresh sign-in asked for (prompt=login): auth_time checked
    created_at    timestamptz NOT NULL,
    expires_at    timestamptz NOT NULL
);

ALTER TABLE sso_identities ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_identities FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_identities_system ON sso_identities TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE sso_flows ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_flows FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_flows_system ON sso_flows TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON sso_identities, sso_flows TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON sso_flows, sso_identities FROM wmanager_runtime;
DROP TABLE sso_flows;
ALTER TABLE sessions DROP COLUMN auth_time;
ALTER TABLE sessions DROP COLUMN sso_connection;
ALTER TABLE memberships DROP COLUMN sso_connection;
DROP TABLE sso_identities;
-- The accounts SSO made have no password: they go (their memberships, sessions with them)
DELETE FROM accounts WHERE sso;
ALTER TABLE accounts DROP COLUMN sso_connection;
ALTER TABLE accounts DROP COLUMN sso;

-- A company that requires SSO (v1.3, requirement 20a; docs/v1.3.md "20 SSO for the panel"): its members open it only
-- from a sign-in through a connection that covers it (its own, or the owner's whose rules name it); the server's owner
-- always with a password and the second factor; and at most two accounts of the company's with a password and a
-- passkey, for a provider that is down, each such sign-in e-mailed to all the company's administrators.

-- +goose Up
ALTER TABLE companies ADD COLUMN sso_required boolean NOT NULL DEFAULT false;

CREATE TABLE sso_breakglass (
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    account_id uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    set_at     timestamptz NOT NULL,
    set_by     uuid REFERENCES accounts ON DELETE SET NULL,
    PRIMARY KEY (company_id, account_id)
);
CREATE INDEX sso_breakglass_account ON sso_breakglass (account_id);
ALTER TABLE sso_breakglass ENABLE ROW LEVEL SECURITY;
ALTER TABLE sso_breakglass FORCE ROW LEVEL SECURITY;
CREATE POLICY sso_breakglass_system ON sso_breakglass TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON sso_breakglass TO wmanager_runtime;

-- The second factor of a session ('totp', 'passkey', 'recovery code', 'the provider'), and of wmanager-sign's codes
-- and tokens with their session's connection: a company that requires SSO opens to them as to their session.
ALTER TABLE sessions ADD COLUMN second_factor text;
ALTER TABLE sign_codes ADD COLUMN sso_connection uuid REFERENCES sso_connections ON DELETE CASCADE;
ALTER TABLE sign_codes ADD COLUMN second_factor text;
ALTER TABLE sign_tokens ADD COLUMN sso_connection uuid REFERENCES sso_connections ON DELETE CASCADE;
ALTER TABLE sign_tokens ADD COLUMN second_factor text;
-- The companies an account for a provider that is down opened in this session or with this token, each noted once
-- (its audit log, an e-mail to its administrators)
ALTER TABLE sessions ADD COLUMN breakglass_noted uuid[] NOT NULL DEFAULT '{}';
ALTER TABLE sign_tokens ADD COLUMN breakglass_noted uuid[] NOT NULL DEFAULT '{}';
GRANT UPDATE ON sign_tokens TO wmanager_runtime;

-- What the company's administrators are e-mailed (an account for a provider that is down signed in, SSO required
-- set...), each to all of them, written with the change itself and sent after; given up a day on.
CREATE TABLE admin_notices (
    id         bigserial PRIMARY KEY,
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    kind       text NOT NULL CHECK (length(kind) BETWEEN 1 AND 100),
    detail     jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(detail) = 'object'),
    at         timestamptz NOT NULL,
    next_try   timestamptz NOT NULL, -- claimed by a sender until then, or tried again then
    error      text NOT NULL DEFAULT ''
);
CREATE INDEX admin_notices_at ON admin_notices (at);
CREATE INDEX admin_notices_next ON admin_notices (next_try);
ALTER TABLE admin_notices ENABLE ROW LEVEL SECURITY;
ALTER TABLE admin_notices FORCE ROW LEVEL SECURITY;
CREATE POLICY admin_notices_system ON admin_notices TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON admin_notices TO wmanager_runtime;
GRANT USAGE ON SEQUENCE admin_notices_id_seq TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON admin_notices FROM wmanager_runtime;
REVOKE ALL ON SEQUENCE admin_notices_id_seq FROM wmanager_runtime;
DROP TABLE admin_notices;
REVOKE UPDATE ON sign_tokens FROM wmanager_runtime;
ALTER TABLE sign_tokens DROP COLUMN breakglass_noted;
ALTER TABLE sessions DROP COLUMN breakglass_noted;
ALTER TABLE sign_tokens DROP COLUMN second_factor;
ALTER TABLE sign_tokens DROP COLUMN sso_connection;
ALTER TABLE sign_codes DROP COLUMN second_factor;
ALTER TABLE sign_codes DROP COLUMN sso_connection;
ALTER TABLE sessions DROP COLUMN second_factor;
REVOKE ALL ON sso_breakglass FROM wmanager_runtime;
DROP TABLE sso_breakglass;
ALTER TABLE companies DROP COLUMN sso_required;

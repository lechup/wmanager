-- An employee's account of a passkey alone (v1.5, part 44d-2; docs/server.md, "Statistics of the computers' use";
-- decided 2026-12-31): made at an invitation's page for an employee whose e-mail has no account here, in a company with
-- no SSO connection of its own; it signs in with its passkey alone (resident, the person verified by it), has no
-- password nor TOTP, and is never a member of a company, nor an SSO account, nor the owner. A new invitation's
-- passkey replaces its passkeys; it goes with its last binding (the employee left or removed, or the company).

-- +goose Up
ALTER TABLE accounts ADD COLUMN passkey_only boolean NOT NULL DEFAULT false;
ALTER TABLE accounts ADD CONSTRAINT accounts_passkey_only
    CHECK (NOT passkey_only OR (password_hash IS NULL AND totp_secret IS NULL AND NOT sso AND sso_connection IS NULL AND NOT is_owner));

-- Never a member: whatever adds one (the owner's form, an SSO connection's rules) is refused here too. An account is
-- made of a passkey alone, never turned into one, so the check sees what stays
-- +goose StatementBegin
CREATE FUNCTION wm_member_not_passkey_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF EXISTS (SELECT 1 FROM accounts a WHERE a.id = NEW.account_id AND a.passkey_only) THEN
        RAISE EXCEPTION 'membership: % is an account of a passkey alone', NEW.account_id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'memberships_not_passkey_only';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER memberships_not_passkey_only BEFORE INSERT OR UPDATE OF account_id ON memberships FOR EACH ROW
    EXECUTE FUNCTION wm_member_not_passkey_only();
-- +goose StatementBegin
CREATE FUNCTION wm_passkey_only_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.passkey_only <> OLD.passkey_only THEN
        RAISE EXCEPTION 'account: % is made of a passkey alone or not, for good', NEW.id
            USING ERRCODE = 'check_violation', CONSTRAINT = 'accounts_passkey_only_immutable';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER accounts_passkey_only_immutable BEFORE UPDATE OF passkey_only ON accounts FOR EACH ROW
    EXECUTE FUNCTION wm_passkey_only_immutable();

-- The passkey's ceremony at an invitation's page (the options given, answered once, within minutes)
ALTER TABLE employee_invitations ADD COLUMN webauthn jsonb;

-- The ceremonies of a sign-in by a passkey alone, before any account is known: the browser's cookie names one
CREATE TABLE passkey_signins (
    token_hash bytea PRIMARY KEY CHECK (length(token_hash) = 32),
    webauthn   jsonb NOT NULL,
    expires_at timestamptz NOT NULL
);
CREATE INDEX passkey_signins_expires ON passkey_signins (expires_at);
ALTER TABLE passkey_signins ENABLE ROW LEVEL SECURITY;
ALTER TABLE passkey_signins FORCE ROW LEVEL SECURITY;
CREATE POLICY passkey_signins_system ON passkey_signins TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON passkey_signins TO wmanager_runtime;

-- An account of a passkey alone goes with its last binding: it has nothing else to open, and holds an e-mail. Judged
-- at the commit, so a transaction moving its binding (a new invitation's passkey) doesn't remove it on the way
-- +goose StatementBegin
CREATE FUNCTION wm_binding_gone() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM accounts a WHERE a.id = OLD.account_id AND a.passkey_only
       AND NOT EXISTS (SELECT 1 FROM employee_accounts b WHERE b.account_id = OLD.account_id);
    RETURN NULL;
END $$;
-- +goose StatementEnd
CREATE CONSTRAINT TRIGGER employee_accounts_gone AFTER DELETE ON employee_accounts DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW EXECUTE FUNCTION wm_binding_gone();
CREATE CONSTRAINT TRIGGER employee_accounts_moved AFTER UPDATE OF account_id ON employee_accounts DEFERRABLE INITIALLY DEFERRED
    FOR EACH ROW WHEN (OLD.account_id IS DISTINCT FROM NEW.account_id) EXECUTE FUNCTION wm_binding_gone();

-- +goose Down
DROP TRIGGER employee_accounts_moved ON employee_accounts;
DROP TRIGGER employee_accounts_gone ON employee_accounts;
DROP FUNCTION wm_binding_gone();
DROP TABLE passkey_signins;
ALTER TABLE employee_invitations DROP COLUMN webauthn;
DROP TRIGGER accounts_passkey_only_immutable ON accounts;
DROP FUNCTION wm_passkey_only_immutable();
DROP TRIGGER memberships_not_passkey_only ON memberships;
DROP FUNCTION wm_member_not_passkey_only();
DELETE FROM accounts WHERE passkey_only;
ALTER TABLE accounts DROP CONSTRAINT accounts_passkey_only;
ALTER TABLE accounts DROP COLUMN passkey_only;

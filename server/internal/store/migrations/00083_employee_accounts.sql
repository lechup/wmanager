-- The employee's own statistics (v1.5, part 44d; docs/server.md, "Statistics of the computers' use"; decided
-- 2026-12-31): an administrator invites an employee of the list by their e-mail there, a one-time link valid 7 days
-- (only its hash kept; one an employee, a new one replacing it); its use by the account of that e-mail binds the
-- employee to it, the account then seeing the employee's own statistics in the company (one employee an account in a
-- company, one account an employee). Lost when the employee leaves (their leaving date: removed) or is removed from
-- the list.
-- Read and written only by the server's own code (no member's policy), as the days are.

-- +goose Up
CREATE TABLE employee_invitations (
    employee_id uuid PRIMARY KEY REFERENCES employees ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    token_hash  bytea NOT NULL UNIQUE CHECK (length(token_hash) = 32),
    -- the list's e-mail it went to: the list's changed since, it is no longer good
    email       text NOT NULL CHECK (email = lower(email) AND length(email) BETWEEN 3 AND 254),
    expires_at  timestamptz NOT NULL,
    created_at  timestamptz NOT NULL
);
CREATE INDEX employee_invitations_company ON employee_invitations (company_id);

CREATE TABLE employee_accounts (
    employee_id uuid PRIMARY KEY REFERENCES employees ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    account_id  uuid NOT NULL REFERENCES accounts ON DELETE CASCADE,
    bound_at    timestamptz NOT NULL,
    UNIQUE (company_id, account_id)
);
CREATE INDEX employee_accounts_account ON employee_accounts (account_id);

ALTER TABLE employee_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE employee_invitations FORCE ROW LEVEL SECURITY;
CREATE POLICY employee_invitations_system ON employee_invitations TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE employee_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE employee_accounts FORCE ROW LEVEL SECURITY;
CREATE POLICY employee_accounts_system ON employee_accounts TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON employee_invitations, employee_accounts TO wmanager_runtime;

-- An employee's leaving date set (by their form, the API, a file of the list, their leave): their binding and an
-- invitation waiting go, whichever way it was set; the date cleared again, a new invitation is needed
-- +goose StatementBegin
CREATE FUNCTION wm_employee_left() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    DELETE FROM employee_accounts WHERE employee_id = NEW.id;
    DELETE FROM employee_invitations WHERE employee_id = NEW.id;
    RETURN NEW;
END $$;
-- +goose StatementEnd
CREATE TRIGGER employees_left AFTER UPDATE OF left_on ON employees FOR EACH ROW WHEN (NEW.left_on IS NOT NULL)
    EXECUTE FUNCTION wm_employee_left();

-- +goose Down
DROP TRIGGER employees_left ON employees;
DROP FUNCTION wm_employee_left();
DROP TABLE employee_accounts;
DROP TABLE employee_invitations;

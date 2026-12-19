-- Each computer's own BIOS password (v1.4, part 33c-2; decided 2026-12-19, docs/v1.4.md "Drivers and BIOS"), kept
-- with its equipment's record, not its enrollment: a reset, a lost computer's wipe or the computer's removal leaves
-- it. Two tables, as BitLocker's keys: what the panel shows of them (the ids the server holds, when they came), which
-- the company's members read; and the passwords, read and written only by the server's own work, the panel showing
-- one to a company's administrator through it, audited (part 33c-3). Only the server's own work writes either.

-- +goose Up
CREATE TABLE bios_passwords (
    record_id     uuid PRIMARY KEY REFERENCES records ON DELETE CASCADE,
    company_id    uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    current_id    text NOT NULL DEFAULT '' CHECK (current_id ~ '^([0-9a-f]{32})?$'), -- the one the BIOS took ("" none)
    current_at    timestamptz, -- when the server learnt it
    current_taken timestamptz, -- when the BIOS took it, by the computer's clock: the newer one stays
    pending_id    text NOT NULL DEFAULT '' CHECK (pending_id ~ '^([0-9a-f]{32})?$'), -- one sent before it is set
    pending_at    timestamptz,
    CHECK ((current_id = '') = (current_at IS NULL) AND (current_id = '') = (current_taken IS NULL)),
    CHECK ((pending_id = '') = (pending_at IS NULL)),
    CHECK (current_id = '' OR current_id <> pending_id)
);
CREATE INDEX bios_passwords_company ON bios_passwords (company_id);
ALTER TABLE bios_passwords ENABLE ROW LEVEL SECURITY;
ALTER TABLE bios_passwords FORCE ROW LEVEL SECURITY;
CREATE POLICY bios_passwords_read ON bios_passwords FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY bios_passwords_system ON bios_passwords TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON bios_passwords TO wmanager_runtime;

CREATE TABLE bios_password_values (
    record_id uuid NOT NULL REFERENCES bios_passwords ON DELETE CASCADE ON UPDATE CASCADE,
    id        text NOT NULL,
    password  text NOT NULL,
    PRIMARY KEY (record_id, id)
);
ALTER TABLE bios_password_values ENABLE ROW LEVEL SECURITY;
ALTER TABLE bios_password_values FORCE ROW LEVEL SECURITY;
CREATE POLICY bios_password_values_system ON bios_password_values TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON bios_password_values TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON bios_password_values FROM wmanager_runtime;
DROP TABLE bios_password_values;
REVOKE ALL ON bios_passwords FROM wmanager_runtime;
DROP TABLE bios_passwords;

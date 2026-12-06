-- BitLocker's recovery keys (v1.2, requirement 27; decided 2026-12-05, docs/v1.2.md): the recovery password of each
-- drive of a computer, as its agent gives them (wmanager-agent bitlocker-keys). Two tables: what the panel shows of
-- them (the drive, the key's id, which BitLocker's recovery screen shows, and when it came), which the company's
-- members read; and the passwords, read and written only by the server's own work, as the secrets' values are, the
-- panel showing one to a company's administrator through it, audited. Only the server's own work writes either.

-- +goose Up
CREATE TABLE bitlocker_keys (
    computer_id text REFERENCES computers ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    protector   text NOT NULL,          -- the recovery password's protector id, "{8-4-4-4-12}" in upper case
    drive       text NOT NULL,          -- the drive's letter when given, "C:"
    given_at    timestamptz NOT NULL,   -- when the server got it
    PRIMARY KEY (computer_id, protector)
);
CREATE INDEX bitlocker_keys_company ON bitlocker_keys (company_id);
ALTER TABLE bitlocker_keys ENABLE ROW LEVEL SECURITY;
ALTER TABLE bitlocker_keys FORCE ROW LEVEL SECURITY;
CREATE POLICY bitlocker_keys_read ON bitlocker_keys FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY bitlocker_keys_system ON bitlocker_keys TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON bitlocker_keys TO wmanager_runtime;

CREATE TABLE bitlocker_passwords (
    computer_id text NOT NULL,
    protector   text NOT NULL,
    password    text NOT NULL,          -- the 48 digits, in 8 groups of 6
    PRIMARY KEY (computer_id, protector),
    FOREIGN KEY (computer_id, protector) REFERENCES bitlocker_keys ON DELETE CASCADE
);
ALTER TABLE bitlocker_passwords ENABLE ROW LEVEL SECURITY;
ALTER TABLE bitlocker_passwords FORCE ROW LEVEL SECURITY;
CREATE POLICY bitlocker_passwords_system ON bitlocker_passwords TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON bitlocker_passwords TO wmanager_runtime;

-- When the computer read the set the server took last, by its own clock: an older read (sends crossing) changes nothing
ALTER TABLE computers ADD COLUMN bitlocker_read_at timestamptz;

-- +goose Down
ALTER TABLE computers DROP COLUMN bitlocker_read_at;
REVOKE ALL ON bitlocker_passwords FROM wmanager_runtime;
DROP TABLE bitlocker_passwords;
REVOKE ALL ON bitlocker_keys FROM wmanager_runtime;
DROP TABLE bitlocker_keys;

-- When each BIOS password was last shown to an administrator (v1.4, part 33c-3; docs/v1.4.md "Drivers and BIOS"), on
-- the computer's page, the equipment's record or in the closing's export: one shown is to be changed, which part 33c-4
-- prepares. By the password's id, so the mark goes with it: moved with its record, kept when the pending one shown
-- becomes the current one, gone with it. The company's members read it, as the ids; only the server's own work writes.

-- +goose Up
CREATE TABLE bios_password_shown (
    record_id  uuid NOT NULL,
    id         text NOT NULL,
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    shown_at   timestamptz NOT NULL,
    PRIMARY KEY (record_id, id),
    FOREIGN KEY (record_id, id) REFERENCES bios_password_values ON DELETE CASCADE ON UPDATE CASCADE
);
CREATE INDEX bios_password_shown_company ON bios_password_shown (company_id);
ALTER TABLE bios_password_shown ENABLE ROW LEVEL SECURITY;
ALTER TABLE bios_password_shown FORCE ROW LEVEL SECURITY;
CREATE POLICY bios_password_shown_read ON bios_password_shown FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY bios_password_shown_system ON bios_password_shown TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON bios_password_shown TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON bios_password_shown FROM wmanager_runtime;
DROP TABLE bios_password_shown;

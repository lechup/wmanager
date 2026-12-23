-- A BIOS without its password (v1.4, part 33d-3c; decided 2026-12-23): a Dell's or an HP's removed for a BIOS update,
-- the computer's own not set again yet (it is after the restart), said by the library's item as one more of its
-- problems, since when, and shown as they are.

-- +goose Up
ALTER TABLE bios_passwords DROP CONSTRAINT bios_passwords_problem_check,
    ADD CONSTRAINT bios_passwords_problem_check
        CHECK (problem IN ('', 'lenovo-first', 'unknown', 'refused', 'maker', 'removed'));

-- +goose Down
ALTER TABLE bios_passwords NO FORCE ROW LEVEL SECURITY;
UPDATE bios_passwords SET problem = '', problem_at = NULL WHERE problem = 'removed';
ALTER TABLE bios_passwords FORCE ROW LEVEL SECURITY;
ALTER TABLE bios_passwords DROP CONSTRAINT bios_passwords_problem_check,
    ADD CONSTRAINT bios_passwords_problem_check CHECK (problem IN ('', 'lenovo-first', 'unknown', 'refused', 'maker'));

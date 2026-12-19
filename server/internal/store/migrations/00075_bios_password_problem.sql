-- Why the library's item bios-password can't set a computer's own BIOS password (v1.4, part 33c-4; docs/v1.4.md
-- "Drivers and BIOS"), as the computer's agent says at each of the item's runs: shown with the record's BIOS
-- password, to the members who see it, and since when. Cleared by the agent, and when the BIOS takes a password.

-- +goose Up
ALTER TABLE bios_passwords
    ADD COLUMN problem text NOT NULL DEFAULT '' CHECK (problem IN ('', 'lenovo-first', 'unknown', 'refused', 'maker')),
    ADD COLUMN problem_at timestamptz,
    ADD CONSTRAINT bios_passwords_problem_at CHECK ((problem = '') = (problem_at IS NULL));

-- +goose Down
ALTER TABLE bios_passwords DROP CONSTRAINT bios_passwords_problem_at, DROP COLUMN problem_at, DROP COLUMN problem;

-- +goose Up
-- A state names the admin list it is signed under (docs/statements.md): states are ordered by it first, then by
-- their serial, so a state under a later list replaces any under an earlier one, whatever its serial.
ALTER TABLE statements ADD COLUMN admins bigint;
UPDATE statements SET admins = 1 WHERE type = 'state';
ALTER TABLE statements ADD CONSTRAINT statements_admins CHECK ((type = 'state') = (admins IS NOT NULL));
CREATE INDEX statements_position ON statements (company_id, admins DESC, serial DESC) WHERE type = 'state';

-- +goose Down
DROP INDEX statements_position;
ALTER TABLE statements DROP CONSTRAINT statements_admins;
ALTER TABLE statements DROP COLUMN admins;

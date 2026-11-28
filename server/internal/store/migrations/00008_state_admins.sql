-- +goose Up
-- A state names the admin list it is signed under (docs/statements.md): states are ordered by it first, then by
-- their serial, which counts within each list. So a state under a later list replaces any under an earlier one,
-- whatever its serial, and a removed key's states under an earlier list take no serial of the later one.
--
-- States kept before (no computer has them yet: v1 isn't released) don't name their list, and can't be read any
-- more: they are removed, to be signed again (their files and secrets' values stay).
DELETE FROM statements WHERE type = 'state';
ALTER TABLE statements ADD COLUMN admins bigint;
ALTER TABLE statements ADD CONSTRAINT statements_admins CHECK ((type = 'state') = (admins IS NOT NULL));
DROP INDEX statements_serial;
CREATE UNIQUE INDEX statements_position ON statements (company_id, admins, serial) WHERE type = 'state';

-- +goose Down
-- States numbered per list may share a serial: they go, as they came (signed again after it)
DELETE FROM statements WHERE type = 'state';
DROP INDEX statements_position;
CREATE UNIQUE INDEX statements_serial ON statements (company_id, serial) WHERE type = 'state';
ALTER TABLE statements DROP CONSTRAINT statements_admins;
ALTER TABLE statements DROP COLUMN admins;

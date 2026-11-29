-- +goose Up
-- What each computer says it holds and has applied (docs/state.md, "On the computer"): the positions of the state
-- it took and of the one its verified copy has, from each poll. The panel shows a computer that holds a newer state
-- than it runs (a server withholding files, a disk full); wmanager-sign hears the newest held. What a computer says
-- is only shown: it is never trusted.
ALTER TABLE computers ADD COLUMN held_admins bigint NOT NULL DEFAULT 0;
ALTER TABLE computers ADD COLUMN held_serial bigint NOT NULL DEFAULT 0;
ALTER TABLE computers ADD COLUMN applied_admins bigint NOT NULL DEFAULT 0;
ALTER TABLE computers ADD COLUMN applied_serial bigint NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE computers DROP COLUMN applied_serial;
ALTER TABLE computers DROP COLUMN applied_admins;
ALTER TABLE computers DROP COLUMN held_serial;
ALTER TABLE computers DROP COLUMN held_admins;

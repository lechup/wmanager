-- What a lost computer's agent reports of its steps on its newest mark (v1.2, requirement 30; docs/v1.2.md: "the
-- lock reported to the server", "the agent tells the server it starts" a wipe): the last step, of which mark, when,
-- and what it said. Shown in the panel, written to the audit log; a computer's own word, as its inventory.

-- +goose Up
ALTER TABLE computers ADD COLUMN mark_step text;
ALTER TABLE computers ADD COLUMN mark_step_mark bytea;
ALTER TABLE computers ADD COLUMN mark_step_at timestamptz;
ALTER TABLE computers ADD COLUMN mark_step_detail text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE computers DROP COLUMN mark_step_detail;
ALTER TABLE computers DROP COLUMN mark_step_at;
ALTER TABLE computers DROP COLUMN mark_step_mark;
ALTER TABLE computers DROP COLUMN mark_step;

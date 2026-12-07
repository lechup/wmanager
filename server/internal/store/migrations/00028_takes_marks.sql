-- Whether a computer's agent asks for its lost and found marks (v1.2, requirement 30; the poll's mark_after): the
-- panel says when a computer marked lost has an agent older than v1.2, which acts on the mark once it updates.

-- +goose Up
ALTER TABLE computers ADD COLUMN takes_marks boolean NOT NULL DEFAULT false;

-- +goose Down
ALTER TABLE computers DROP COLUMN takes_marks;

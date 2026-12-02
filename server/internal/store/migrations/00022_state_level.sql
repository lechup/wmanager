-- The level of the state's format each computer's agent takes (v1.1, requirement 34; verify.StateLevel): an agent of
-- v1.0 tells none (1); one of v1.1 tells 2, and takes a state with maintenance windows. The panel offers those once
-- every computer of the company takes them.

-- +goose Up
ALTER TABLE computers ADD COLUMN state_level smallint NOT NULL DEFAULT 1 CHECK (state_level BETWEEN 1 AND 100);

-- +goose Down
ALTER TABLE computers DROP COLUMN state_level;

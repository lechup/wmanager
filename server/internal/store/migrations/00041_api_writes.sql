-- The API's writes (v1.3, requirement 22b; docs/api.md): an action's run started by an API token names the token (the
-- audit log names it too, with its name and who made it). A token removed leaves its runs without one.

-- +goose Up
ALTER TABLE action_runs ADD COLUMN requested_by_token uuid REFERENCES api_tokens ON DELETE SET NULL;
CREATE INDEX action_runs_token ON action_runs (requested_by_token) WHERE requested_by_token IS NOT NULL;

-- +goose Down
DROP INDEX action_runs_token;
ALTER TABLE action_runs DROP COLUMN requested_by_token;

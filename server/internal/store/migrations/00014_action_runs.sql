-- +goose Up
-- The runs of the actions approved in advance (stage 5b, docs/agent.md "Actions approved in advance"): one for each
-- computer an action is started on from the panel, without a key, in the order they came (seq: what a poll hands out
-- after). The computer runs one only when its verified state lists the action for one of its groups, the parameters
-- fit their signed bounds and its runs in the last hour are fewer than its signed limit; what it tells is only shown.
CREATE TABLE action_runs (
    seq          bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    company_id   uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    id           text NOT NULL CHECK (id ~ '^[0-9a-f]{32}$'),
    computer_id  text NOT NULL REFERENCES computers ON DELETE CASCADE,
    action       text NOT NULL,
    params       jsonb NOT NULL,
    requested_by uuid REFERENCES accounts ON DELETE SET NULL,
    requested_at timestamptz NOT NULL,
    expires      timestamptz NOT NULL,
    status       text NOT NULL DEFAULT 'waiting'
                 CHECK (status IN ('waiting', 'running', 'done', 'failed', 'expired', 'refused')),
    started_at   timestamptz,
    ended_at     timestamptz,
    exit_code    integer,
    took_ms      bigint,
    reason       text NOT NULL DEFAULT '',
    output       text NOT NULL DEFAULT '',
    output_cut   boolean NOT NULL DEFAULT false,
    PRIMARY KEY (company_id, id, computer_id)
);
CREATE INDEX action_runs_computer ON action_runs (computer_id, seq);
CREATE INDEX action_runs_company ON action_runs (company_id, requested_at DESC);
ALTER TABLE action_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE action_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY action_runs_read ON action_runs FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY action_runs_system ON action_runs TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON action_runs TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON action_runs FROM wmanager_runtime;
DROP TABLE action_runs;

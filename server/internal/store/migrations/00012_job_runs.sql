-- +goose Up
-- The runs of the signed jobs (stage 5a, docs/agent.md "Single jobs"): one per job and computer it names, made when
-- the job is kept, in the order the jobs came (seq: what a poll hands out after). The computer tells when it starts
-- a run, its output as it comes, and how it ended; what it tells is only shown (the job's signature is what it
-- checks before it runs).
CREATE TABLE job_runs (
    seq         bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    job         text NOT NULL,
    computer_id text NOT NULL REFERENCES computers ON DELETE CASCADE,
    status      text NOT NULL DEFAULT 'waiting'
                CHECK (status IN ('waiting', 'running', 'done', 'failed', 'expired', 'refused', 'stopped')),
    expires     timestamptz NOT NULL,
    started_at  timestamptz,
    ended_at    timestamptz,
    exit_code   integer,
    took_ms     bigint,
    reason      text NOT NULL DEFAULT '',  -- why it was refused, or failed without an exit code
    output      text NOT NULL DEFAULT '',
    output_cut  boolean NOT NULL DEFAULT false,
    script      bytea NOT NULL CHECK (length(script) = 32),  -- the job's script: the computer may fetch it
    PRIMARY KEY (company_id, job, computer_id)
);
CREATE INDEX job_runs_computer ON job_runs (computer_id, seq);
CREATE INDEX job_runs_company ON job_runs (company_id, job);
ALTER TABLE job_runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE job_runs FORCE ROW LEVEL SECURITY;
CREATE POLICY job_runs_read ON job_runs FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY job_runs_system ON job_runs TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON job_runs TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON job_runs FROM wmanager_runtime;
DROP TABLE job_runs;

-- A Windows reset (v1.3, requirement 31; docs/v1.3.md "reset"): when a run of the library's `reset` item starts,
-- the computer is marked as being reset (its BitLocker keys deleted, none asked for or taken while it is); a reset
-- that didn't happen (its script ended with an error, or the computer asked the server again an hour after) takes
-- the mark off and says when.

-- +goose Up
-- The library's item a job's script is (its name; '' for a script of the company's own): a reset is known by it
ALTER TABLE job_runs ADD COLUMN item text NOT NULL DEFAULT '';
ALTER TABLE computers ADD COLUMN reset_at timestamptz;
ALTER TABLE computers ADD COLUMN reset_job text;
ALTER TABLE computers ADD COLUMN reset_failed_at timestamptz;

-- +goose Down
ALTER TABLE computers DROP COLUMN reset_failed_at;
ALTER TABLE computers DROP COLUMN reset_job;
ALTER TABLE computers DROP COLUMN reset_at;
ALTER TABLE job_runs DROP COLUMN item;

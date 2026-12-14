-- An employee leaving from the panel (v1.3, requirement 31b; docs/employees.md "Leaving, from the panel"): the
-- company's share for the leavers' profiles; the employee and the values of a run of the library's employees' jobs,
-- which the employee's page shows the leave by; and a draft's key, which keeps one waiting draft per computer and
-- account of a leave (a second click, or a second administrator, drafts nothing more).

-- +goose Up
-- The share employee-leave copies a leaver's profile to (\\server\share and folders); none: not copied
CREATE TABLE company_leavers (
    company_id uuid PRIMARY KEY REFERENCES companies ON DELETE CASCADE,
    share      text NOT NULL CHECK (length(share) BETWEEN 1 AND 600),
    set_at     timestamptz NOT NULL,
    set_by     uuid REFERENCES accounts ON DELETE SET NULL
);
-- The company's administrators read it; the server alone writes it, after its check that an administrator asked
-- (a policy to read and one to write, as 00020 split company_loki's)
ALTER TABLE company_leavers ENABLE ROW LEVEL SECURITY;
ALTER TABLE company_leavers FORCE ROW LEVEL SECURITY;
CREATE POLICY company_leavers_read ON company_leavers FOR SELECT TO wmanager_runtime
    USING (wm_system() OR EXISTS (SELECT 1 FROM memberships m JOIN accounts a ON a.id = m.account_id
                                  WHERE m.company_id = company_leavers.company_id AND m.account_id = wm_account()
                                    AND m.role = 'admin' AND NOT a.disabled));
CREATE POLICY company_leavers_system ON company_leavers TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON company_leavers TO wmanager_runtime;

-- The employee of a run of the library's employees' jobs (their value "employee", 32 hex digits; '' for another
-- job), and the job's values (the account, the leave's date and share)
ALTER TABLE job_runs ADD COLUMN employee text NOT NULL DEFAULT '';
ALTER TABLE job_runs ADD COLUMN job_values jsonb NOT NULL DEFAULT '{}';
CREATE INDEX job_runs_employee ON job_runs (company_id, employee, item) WHERE employee <> '';

-- A waiting draft's key: one draft of a key waits at a time (a leave's: the item, the employee, the computer, the
-- account); signing it (deleting the draft) frees it, its run there from then on
ALTER TABLE drafts ADD COLUMN once_key text;
CREATE UNIQUE INDEX drafts_once ON drafts (company_id, once_key) WHERE once_key IS NOT NULL;

-- +goose Down
DROP INDEX drafts_once;
ALTER TABLE drafts DROP COLUMN once_key;
DROP INDEX job_runs_employee;
ALTER TABLE job_runs DROP COLUMN job_values;
ALTER TABLE job_runs DROP COLUMN employee;
REVOKE ALL ON company_leavers FROM wmanager_runtime;
DROP TABLE company_leavers;

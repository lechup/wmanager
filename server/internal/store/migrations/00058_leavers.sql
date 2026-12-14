-- An employee leaving from the panel (v1.3, requirement 31b; docs/employees.md "The panel"): the company's share for
-- the leavers' profiles, and the employee a run of the library's employees' jobs is for, which the employee's page
-- shows the leave's runs by.

-- +goose Up
-- The share employee-leave copies a leaver's profile to (\\server\share and folders; '' for none: not copied)
ALTER TABLE companies ADD COLUMN leavers_share text NOT NULL DEFAULT '' CHECK (length(leavers_share) <= 600);
-- The employee of a run of the library's employees' jobs (their value "employee", 32 hex digits; '' for another job)
ALTER TABLE job_runs ADD COLUMN employee text NOT NULL DEFAULT '';
CREATE INDEX job_runs_employee ON job_runs (company_id, employee, item) WHERE employee <> '';

-- +goose Down
DROP INDEX job_runs_employee;
ALTER TABLE job_runs DROP COLUMN employee;
ALTER TABLE companies DROP COLUMN leavers_share;

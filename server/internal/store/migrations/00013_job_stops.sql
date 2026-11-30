-- +goose Up
-- The signed stops of the jobs (stage 5a, docs/agent.md "Single jobs"): one for each computer a stop names, handed to
-- it at its polls in the order they came (seq), whatever its run's state: the agent ends the job if it runs, refuses
-- it if it waits or comes later. A run still waiting on the server is stopped there at once (it isn't handed).
CREATE TABLE job_stops (
    seq         bigint GENERATED ALWAYS AS IDENTITY UNIQUE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    job         text NOT NULL,
    computer_id text NOT NULL REFERENCES computers ON DELETE CASCADE,
    stop        bytea NOT NULL CHECK (length(stop) = 32), -- the stop's hash: its statement
    PRIMARY KEY (company_id, stop, computer_id)
);
CREATE INDEX job_stops_computer ON job_stops (computer_id, seq);
ALTER TABLE job_stops ENABLE ROW LEVEL SECURITY;
ALTER TABLE job_stops FORCE ROW LEVEL SECURITY;
CREATE POLICY job_stops_read ON job_stops FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY job_stops_system ON job_stops TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON job_stops TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON job_stops FROM wmanager_runtime;
DROP TABLE job_stops;

-- The monthly compliance report (v1.2, requirement 14): turned on per company; each month's made once, its PDF and
-- CSV kept two years as a history for audits, and sent by e-mail to the company's alert addresses. The company's
-- members read the reports (the panel shows them to its administrators); only the server's own work writes them.

-- +goose Up
ALTER TABLE compliance_settings ADD COLUMN monthly boolean NOT NULL DEFAULT false;
CREATE TABLE compliance_reports (
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    month       date NOT NULL,                 -- its month's first day
    made_at     timestamptz NOT NULL,
    lang        text NOT NULL,
    pdf         bytea NOT NULL,
    csv         bytea NOT NULL,
    sent_at     timestamptz,                   -- when the e-mail went (NULL: not sent, or no address)
    send_error  text NOT NULL DEFAULT '',      -- why it couldn't be sent
    PRIMARY KEY (company_id, month)
);
CREATE INDEX compliance_reports_prune ON compliance_reports (month);
ALTER TABLE compliance_reports ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance_reports FORCE ROW LEVEL SECURITY;
CREATE POLICY compliance_reports_read ON compliance_reports FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY compliance_reports_system ON compliance_reports TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON compliance_reports TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON compliance_reports FROM wmanager_runtime;
DROP TABLE compliance_reports;
ALTER TABLE compliance_settings DROP COLUMN monthly;

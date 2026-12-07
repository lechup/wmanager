-- A company's compliance report's settings (v1.2, requirement 14; docs/v1.2.md "14 A compliance report per company"):
-- the checks on, their thresholds, the local administrators allowed, and whether its Windows 10 computers have the
-- extended security updates. The company's members read them; only the server writes them, after its check that an
-- administrator asked (in the company's audit log as compliance.set).

-- +goose Up
CREATE TABLE compliance_settings (
    company_id     uuid PRIMARY KEY REFERENCES companies ON DELETE CASCADE,
    checks         text[] NOT NULL,
    signature_days integer NOT NULL CHECK (signature_days BETWEEN 1 AND 30),
    update_days    integer NOT NULL CHECK (update_days BETWEEN 1 AND 90),
    contact_days   integer NOT NULL CHECK (contact_days BETWEEN 1 AND 90),
    admins         text[] NOT NULL,
    win10_esu      boolean NOT NULL,
    set_at         timestamptz NOT NULL,
    set_by         uuid REFERENCES accounts ON DELETE SET NULL
);
ALTER TABLE compliance_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE compliance_settings FORCE ROW LEVEL SECURITY;
CREATE POLICY compliance_settings_read ON compliance_settings FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY compliance_settings_system ON compliance_settings TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON compliance_settings TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON compliance_settings FROM wmanager_runtime;
DROP TABLE compliance_settings;

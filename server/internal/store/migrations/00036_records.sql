-- Hardware records, the employees and the sites (v1.3, requirement 35; docs/v1.3.md "35 Hardware records, the
-- employees and the sites"). Each company's own lists, kept by the server only: the company's members read the sites
-- and records (the server shows a person the records of their units' computers only), its administrators the
-- employees and who had what (personal data); only the server writes them, after its check that an administrator
-- asked (in the company's audit log as site.*, employee.* and record.*).

-- +goose Up
CREATE TABLE sites (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    name       text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    notes      text NOT NULL DEFAULT '' CHECK (length(notes) <= 2000)
);
CREATE UNIQUE INDEX sites_name ON sites (company_id, lower(name));

-- An employee: not an account of the panel (one may be linked, for remote work in v2). Their local Windows account,
-- made by v1.3's jobs (requirement 31), can't be renamed once made (account_made).
CREATE TABLE employees (
    id            uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id    uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    name          text NOT NULL CHECK (length(name) BETWEEN 1 AND 100),
    email         text NOT NULL DEFAULT '' CHECK (length(email) <= 254),
    account       text NOT NULL DEFAULT '' CHECK (account = '' OR (account ~ '^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$' AND account !~ '\.$')),
    account_made  boolean NOT NULL DEFAULT false,
    site_id       uuid REFERENCES sites ON DELETE SET NULL,
    panel_account uuid REFERENCES accounts ON DELETE SET NULL,
    notes         text NOT NULL DEFAULT '' CHECK (length(notes) <= 2000),
    joined_on     date,
    left_on       date CHECK (left_on IS NULL OR joined_on IS NULL OR left_on >= joined_on),
    created_at    timestamptz NOT NULL
);
CREATE INDEX employees_company ON employees (company_id);
-- One employee who hasn't left per Windows account in a company (Windows' names don't tell case)
CREATE UNIQUE INDEX employees_account ON employees (company_id, lower(account)) WHERE account <> '' AND left_on IS NULL;

-- A record of a piece of equipment: of an enrolled computer, or by its serial number alone (not enrolled yet, or
-- removed: the record outlives the enrollment).
CREATE TABLE records (
    id             uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id     uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    computer_id    text UNIQUE REFERENCES computers ON DELETE SET NULL,
    serial         text NOT NULL DEFAULT '' CHECK (length(serial) <= 100),
    model          text NOT NULL DEFAULT '' CHECK (length(model) <= 200),
    employee_id    uuid REFERENCES employees ON DELETE SET NULL,
    site_id        uuid REFERENCES sites ON DELETE SET NULL,
    asset_tag      text NOT NULL DEFAULT '' CHECK (length(asset_tag) <= 64),
    purchased_on   date,
    supplier       text NOT NULL DEFAULT '' CHECK (length(supplier) <= 200),
    invoice        text NOT NULL DEFAULT '' CHECK (length(invoice) <= 100),
    warranty_until date,
    notes          text NOT NULL DEFAULT '' CHECK (length(notes) <= 2000),
    set_at         timestamptz NOT NULL,
    set_by         uuid REFERENCES accounts ON DELETE SET NULL
);
CREATE INDEX records_company ON records (company_id);
CREATE INDEX records_serial ON records (company_id, lower(serial)) WHERE serial <> '';

-- Who had a piece of equipment, from when to when (the employee's page lists them).
CREATE TABLE record_holders (
    record_id   uuid NOT NULL REFERENCES records ON DELETE CASCADE,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    employee_id uuid NOT NULL REFERENCES employees ON DELETE CASCADE,
    since       timestamptz NOT NULL,
    until       timestamptz CHECK (until IS NULL OR until >= since)
);
CREATE INDEX record_holders_record ON record_holders (record_id, since);
CREATE INDEX record_holders_employee ON record_holders (employee_id, since);

ALTER TABLE sites ENABLE ROW LEVEL SECURITY;
ALTER TABLE sites FORCE ROW LEVEL SECURITY;
CREATE POLICY sites_read ON sites FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY sites_system ON sites TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE employees ENABLE ROW LEVEL SECURITY;
ALTER TABLE employees FORCE ROW LEVEL SECURITY;
CREATE POLICY employees_read ON employees FOR SELECT TO wmanager_runtime USING (wm_admin(company_id));
CREATE POLICY employees_system ON employees TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE records ENABLE ROW LEVEL SECURITY;
ALTER TABLE records FORCE ROW LEVEL SECURITY;
CREATE POLICY records_read ON records FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY records_system ON records TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
ALTER TABLE record_holders ENABLE ROW LEVEL SECURITY;
ALTER TABLE record_holders FORCE ROW LEVEL SECURITY;
CREATE POLICY record_holders_read ON record_holders FOR SELECT TO wmanager_runtime USING (wm_admin(company_id));
CREATE POLICY record_holders_system ON record_holders TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON sites, employees, records, record_holders TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON sites, employees, records, record_holders FROM wmanager_runtime;
DROP TABLE record_holders;
DROP TABLE records;
DROP TABLE employees;
DROP TABLE sites;

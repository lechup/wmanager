-- The alert of an employee's account still without a password of their own 24 hours after the inventory first told
-- it (v1.3, requirement 31; docs/v1.3.md: anyone at the console can take it until the employee's first sign-in): on
-- by default, so the companies that saved their settings get it on as well.

-- +goose Up
-- The table's owner, which runs the migrations, is under its forced row-level security too: lifted for the rows'
-- changes, within the migration's transaction
ALTER TABLE alert_settings NO FORCE ROW LEVEL SECURITY;
UPDATE alert_settings SET kinds = kinds || ARRAY['password'] WHERE NOT 'password' = ANY(kinds);
ALTER TABLE alert_settings FORCE ROW LEVEL SECURITY;

-- +goose Down
ALTER TABLE alert_settings NO FORCE ROW LEVEL SECURITY;
UPDATE alert_settings SET kinds = array_remove(kinds, 'password');
ALTER TABLE alert_settings FORCE ROW LEVEL SECURITY;

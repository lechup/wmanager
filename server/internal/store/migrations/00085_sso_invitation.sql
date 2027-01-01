-- An employee's invitation taken through the company's SSO (v1.5, part 44d-3; docs/v1.5.md, decided 2027-01-01): a
-- sign-in started at the invitation's page keeps its employee, so the sign-in's end may make the account of SSO's of
-- the invitation's e-mail though the provider's groups give it no role; the invitation is then accepted as any is.
-- No foreign key: the sign-in's end checks the invitation as it is then (a flow lives minutes).

-- +goose Up
ALTER TABLE sso_flows ADD COLUMN invitation uuid;

-- +goose Down
ALTER TABLE sso_flows DROP COLUMN invitation;

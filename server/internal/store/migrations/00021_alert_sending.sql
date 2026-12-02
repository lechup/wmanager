-- The alerts' sending (v1.1, requirement 13, 13b; decided 2026-12-02: e-mail through the server's SMTP and webhooks,
-- each POST signed with HMAC-SHA256; on an alert's start and end only). Each place sent to keeps the last event it
-- got (seq): what follows is sent together, again at the next turn when it fails, given up after a day. The e-mail
-- addresses and their language are the company's settings; a webhook's secret is made by the server, shown once.

-- +goose Up
ALTER TABLE alert_settings
    ADD COLUMN emails         text[] NOT NULL DEFAULT '{}',
    ADD COLUMN lang           text NOT NULL DEFAULT 'en',
    ADD COLUMN email_seq      bigint NOT NULL DEFAULT 0,
    ADD COLUMN email_error    text NOT NULL DEFAULT '',
    ADD COLUMN email_error_at timestamptz;

CREATE TABLE alert_webhooks (
    id         uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    url        text NOT NULL CHECK (url ~ '^https://' AND length(url) <= 500),
    secret     text NOT NULL,
    seq        bigint NOT NULL,             -- the last event sent
    added_at   timestamptz NOT NULL,
    added_by   uuid REFERENCES accounts ON DELETE SET NULL,
    error      text NOT NULL DEFAULT '',    -- why the last sending failed, a message of the panel ('' since one went through)
    error_at   timestamptz
);
CREATE INDEX alert_webhooks_company ON alert_webhooks (company_id);

-- The company's administrators read its webhooks (the panel shows them, never their secrets again); only the
-- server writes them, after its check that an administrator asked, and sends.
ALTER TABLE alert_webhooks ENABLE ROW LEVEL SECURITY;
ALTER TABLE alert_webhooks FORCE ROW LEVEL SECURITY;
CREATE POLICY alert_webhooks_read ON alert_webhooks FOR SELECT TO wmanager_runtime
    USING (wm_system() OR EXISTS (SELECT 1 FROM memberships m JOIN accounts a ON a.id = m.account_id
                                  WHERE m.company_id = alert_webhooks.company_id AND m.account_id = wm_account()
                                    AND m.role = 'admin' AND NOT a.disabled));
CREATE POLICY alert_webhooks_system ON alert_webhooks TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON alert_webhooks TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON alert_webhooks FROM wmanager_runtime;
DROP TABLE alert_webhooks;
ALTER TABLE alert_settings DROP COLUMN emails, DROP COLUMN lang, DROP COLUMN email_seq, DROP COLUMN email_error,
    DROP COLUMN email_error_at;

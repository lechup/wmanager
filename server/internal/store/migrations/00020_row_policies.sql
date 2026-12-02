-- Row security (the review of #130, 2026-12-02): member_rights and company_loki are written by the server's own
-- work only (after its check that an administrator asked), but their policies were for every command with the
-- members' (the administrators') USING, so a member's transaction could delete their rows. Reading stays as it was;
-- writing is the server's own work only, as for the alerts.

-- +goose Up
DROP POLICY member_rights_member ON member_rights;
CREATE POLICY member_rights_read ON member_rights FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY member_rights_system ON member_rights TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());

DROP POLICY company_loki_admin ON company_loki;
CREATE POLICY company_loki_read ON company_loki FOR SELECT TO wmanager_runtime
    USING (wm_system() OR EXISTS (SELECT 1 FROM memberships m JOIN accounts a ON a.id = m.account_id
                                  WHERE m.company_id = company_loki.company_id AND m.account_id = wm_account()
                                    AND m.role = 'admin' AND NOT a.disabled));
CREATE POLICY company_loki_system ON company_loki TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());

-- +goose Down
DROP POLICY company_loki_system ON company_loki;
DROP POLICY company_loki_read ON company_loki;
CREATE POLICY company_loki_admin ON company_loki TO wmanager_runtime
    USING (wm_system() OR EXISTS (SELECT 1 FROM memberships m JOIN accounts a ON a.id = m.account_id
                                  WHERE m.company_id = company_loki.company_id AND m.account_id = wm_account()
                                    AND m.role = 'admin' AND NOT a.disabled))
    WITH CHECK (wm_system());
DROP POLICY member_rights_system ON member_rights;
DROP POLICY member_rights_read ON member_rights;
CREATE POLICY member_rights_member ON member_rights TO wmanager_runtime
    USING (wm_member(company_id)) WITH CHECK (wm_system());

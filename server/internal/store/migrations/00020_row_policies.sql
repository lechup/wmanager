-- Row security (the review of #130, 2026-12-02): these tables are written by the server's own work only (after its
-- checks: that an administrator asked, a signature, an enrolled computer), but their policies were for every command
-- with the members' (the administrators') USING, so a member's transaction could delete or change their rows.
-- Reading stays as it was; writing is the server's own work only, as for the alerts. A member's own transaction
-- still writes the drafts and the files of drafts, by design.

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

DROP POLICY computers_member ON computers;
CREATE POLICY computers_read ON computers FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY computers_system ON computers TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
DROP POLICY admin_lists_member ON admin_lists;
CREATE POLICY admin_lists_read ON admin_lists FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY admin_lists_system ON admin_lists TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
DROP POLICY statements_member ON statements;
CREATE POLICY statements_read ON statements FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY statements_system ON statements TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
DROP POLICY enrollment_tokens_admin ON enrollment_tokens;
CREATE POLICY enrollment_tokens_read ON enrollment_tokens FOR SELECT TO wmanager_runtime
    USING (wm_system() OR EXISTS (SELECT 1 FROM memberships m JOIN accounts a ON a.id = m.account_id
                                  WHERE m.company_id = enrollment_tokens.company_id AND m.account_id = wm_account()
                                    AND m.role = 'admin' AND NOT a.disabled));
CREATE POLICY enrollment_tokens_system ON enrollment_tokens TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
DROP POLICY stored_files_member ON stored_files;
CREATE POLICY stored_files_read ON stored_files FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY stored_files_system ON stored_files TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());

-- +goose Down
DROP POLICY enrollment_tokens_system ON enrollment_tokens;
DROP POLICY enrollment_tokens_read ON enrollment_tokens;
CREATE POLICY enrollment_tokens_admin ON enrollment_tokens TO wmanager_runtime
    USING (wm_system() OR EXISTS (SELECT 1 FROM memberships m JOIN accounts a ON a.id = m.account_id
                                  WHERE m.company_id = enrollment_tokens.company_id AND m.account_id = wm_account()
                                    AND m.role = 'admin' AND NOT a.disabled))
    WITH CHECK (wm_system());
DROP POLICY stored_files_system ON stored_files;
DROP POLICY stored_files_read ON stored_files;
CREATE POLICY stored_files_member ON stored_files TO wmanager_runtime
    USING (wm_member(company_id)) WITH CHECK (wm_member(company_id));
DROP POLICY statements_system ON statements;
DROP POLICY statements_read ON statements;
CREATE POLICY statements_member ON statements TO wmanager_runtime
    USING (wm_member(company_id)) WITH CHECK (wm_member(company_id));
DROP POLICY admin_lists_system ON admin_lists;
DROP POLICY admin_lists_read ON admin_lists;
CREATE POLICY admin_lists_member ON admin_lists TO wmanager_runtime
    USING (wm_member(company_id)) WITH CHECK (wm_member(company_id));
DROP POLICY computers_system ON computers;
DROP POLICY computers_read ON computers;
CREATE POLICY computers_member ON computers TO wmanager_runtime
    USING (wm_member(company_id)) WITH CHECK (wm_member(company_id));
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

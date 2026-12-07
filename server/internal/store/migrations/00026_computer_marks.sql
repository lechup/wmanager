-- A lost computer's marks (v1.2, requirement 30; decided 2026-12-05, docs/v1.2.md): the signed lost and found
-- statements of each computer, as wmanager-sign gave them, every one kept (the newest by its signing time stands, and
-- is handed to the computer at its poll). The company's members read them; only the server's own work writes.

-- +goose Up
CREATE TABLE computer_marks (
    seq         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    computer_id text NOT NULL REFERENCES computers ON DELETE CASCADE,
    hash        bytea NOT NULL UNIQUE CHECK (length(hash) = 32),
    type        text NOT NULL CHECK (type IN ('lost', 'found')),
    action      text CHECK ((type = 'lost' AND action IN ('lock', 'wipe')) OR (type = 'found' AND action IS NULL)),
    signed      bytea NOT NULL,          -- the signed statement, as wmanager-sign gave it (verify.Signed, JSON)
    signed_at   timestamptz NOT NULL,    -- the mark's own signing time, which orders a computer's marks
    signed_by   text NOT NULL,
    created_by  uuid REFERENCES accounts ON DELETE SET NULL,
    received_at timestamptz NOT NULL
);
-- One mark of a computer at each time (SubmitMark takes only one after the newest), the newest found by it
CREATE UNIQUE INDEX computer_marks_newest ON computer_marks (computer_id, signed_at DESC);
CREATE INDEX computer_marks_company ON computer_marks (company_id);
ALTER TABLE computer_marks ENABLE ROW LEVEL SECURITY;
ALTER TABLE computer_marks FORCE ROW LEVEL SECURITY;
CREATE POLICY computer_marks_read ON computer_marks FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY computer_marks_system ON computer_marks TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, DELETE ON computer_marks TO wmanager_runtime;

-- Drafts of marks, which the panel prepares for wmanager-sign
ALTER TABLE drafts DROP CONSTRAINT drafts_type_check;
ALTER TABLE drafts ADD CONSTRAINT drafts_type_check CHECK (type IN ('state', 'job', 'stop', 'lost', 'found'));

-- +goose Down
DELETE FROM drafts WHERE type IN ('lost', 'found');
ALTER TABLE drafts DROP CONSTRAINT drafts_type_check;
ALTER TABLE drafts ADD CONSTRAINT drafts_type_check CHECK (type IN ('state', 'job', 'stop'));
REVOKE ALL ON computer_marks FROM wmanager_runtime;
DROP TABLE computer_marks;

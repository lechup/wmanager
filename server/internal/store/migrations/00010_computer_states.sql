-- +goose Up
-- What each computer says it holds and has applied (docs/state.md, "On the computer"), from each poll: the position
-- of the state it took, that statement's hash, and the position of the one its verified copy has. What it holds
-- counts (wmanager-sign signs no state whose serial isn't above the newest held) only when proven: the server has
-- that state, or the computer sent it, signed, and it checked against the company's chain (decided 2026-11-29). A
-- key taken from a computer can't block the signing with a serial no state has. The rest is only shown.
ALTER TABLE computers ADD COLUMN held_admins bigint NOT NULL DEFAULT 0;
ALTER TABLE computers ADD COLUMN held_serial bigint NOT NULL DEFAULT 0;
ALTER TABLE computers ADD COLUMN held_hash bytea CHECK (length(held_hash) = 32);
ALTER TABLE computers ADD COLUMN held_proven boolean NOT NULL DEFAULT false;
ALTER TABLE computers ADD COLUMN applied_admins bigint NOT NULL DEFAULT 0;
ALTER TABLE computers ADD COLUMN applied_serial bigint NOT NULL DEFAULT 0;
ALTER TABLE computers ADD COLUMN reported_at timestamptz;

-- The states computers sent, signed, that the server didn't have (a backup restored after they were kept): each
-- checked against the company's chain before it is kept. By the hash of its statement.
CREATE TABLE held_states (
    company_id uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    hash       bytea NOT NULL CHECK (length(hash) = 32),
    admins     bigint NOT NULL,
    serial     bigint NOT NULL,
    signed     bytea NOT NULL,
    created_at timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (company_id, hash)
);
ALTER TABLE held_states ENABLE ROW LEVEL SECURITY;
ALTER TABLE held_states FORCE ROW LEVEL SECURITY;
CREATE POLICY held_states_system ON held_states TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT ON held_states TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON held_states FROM wmanager_runtime;
DROP TABLE held_states;
ALTER TABLE computers DROP COLUMN reported_at;
ALTER TABLE computers DROP COLUMN applied_serial;
ALTER TABLE computers DROP COLUMN applied_admins;
ALTER TABLE computers DROP COLUMN held_proven;
ALTER TABLE computers DROP COLUMN held_hash;
ALTER TABLE computers DROP COLUMN held_serial;
ALTER TABLE computers DROP COLUMN held_admins;

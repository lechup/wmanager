-- A network's work (v1.4, docs/v1.4.md "Which computer does the work"): a discovery of a signed network's devices,
-- asked by the day (asked_by NULL) or by an administrator. The server picks a computer of the state in the network
-- now (computer_id, picked_at, a seq in the order the computer is handed work in), hands it the work in its poll
-- (given_at), and takes back its result (done) or its refusal (the computer then tried, the next one picked); work
-- nobody did by its expiry is expired. Only the server writes it; the company's members read it, and the server shows
-- a person what their rights reach. Kept 90 days (retention.Keeper); a result only until a newer one of its network.

-- +goose Up
CREATE SEQUENCE network_work_seq;

CREATE TABLE network_work (
    id          uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    company_id  uuid NOT NULL REFERENCES companies ON DELETE CASCADE,
    network_id  uuid NOT NULL REFERENCES networks ON DELETE CASCADE,
    kind        text NOT NULL CHECK (kind IN ('discovery')),
    asked_by    uuid REFERENCES accounts ON DELETE SET NULL,
    by_day      boolean NOT NULL,
    asked_at    timestamptz NOT NULL,
    expires     timestamptz NOT NULL,
    status      text NOT NULL DEFAULT 'waiting' CHECK (status IN ('waiting', 'given', 'done', 'expired')),
    computer_id text REFERENCES computers ON DELETE SET NULL,
    seq         bigint,
    picked_at   timestamptz,
    given_at    timestamptz,
    tried       text[] NOT NULL DEFAULT '{}',
    refusals    jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(refusals) = 'array'),
    done_at     timestamptz,
    done_by     text REFERENCES computers ON DELETE SET NULL,
    result      jsonb,
    devices     integer,
    random      integer
);
CREATE INDEX network_work_network ON network_work (network_id, asked_at DESC);
CREATE INDEX network_work_computer ON network_work (computer_id, seq) WHERE status IN ('waiting', 'given');
CREATE INDEX network_work_company ON network_work (company_id, asked_at);

ALTER TABLE network_work ENABLE ROW LEVEL SECURITY;
ALTER TABLE network_work FORCE ROW LEVEL SECURITY;
CREATE POLICY network_work_read ON network_work FOR SELECT TO wmanager_runtime USING (wm_member(company_id));
CREATE POLICY network_work_system ON network_work TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON network_work TO wmanager_runtime;
GRANT USAGE ON SEQUENCE network_work_seq TO wmanager_runtime;

-- Whether a computer's agent takes networks' work (its poll says work=: only such a computer is picked), and when it
-- was last handed a discovery (none is picked again within the agent's own limit, 10 minutes)
ALTER TABLE computers ADD COLUMN takes_work boolean NOT NULL DEFAULT false, ADD COLUMN work_given_at timestamptz;

-- +goose Down
ALTER TABLE computers DROP COLUMN takes_work, DROP COLUMN work_given_at;
REVOKE ALL ON network_work FROM wmanager_runtime;
REVOKE ALL ON SEQUENCE network_work_seq FROM wmanager_runtime;
DROP TABLE network_work;
DROP SEQUENCE network_work_seq;

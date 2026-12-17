-- The signed networks each computer is in now (v1.4, docs/v1.4.md "Which computer does the work"), as its last poll
-- told them: [{"id": <the network's id>, "cable": <through a cable>}, ...] (an agent before v1.4 tells none: []),
-- and whether it runs on mains power (null: not told, with no network). Written by the server only when it changes;
-- the server picks a computer for a network's work among those of a recent last contact.

-- +goose Up
ALTER TABLE computers
    ADD COLUMN networks_now jsonb NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(networks_now) = 'array'),
    ADD COLUMN on_mains boolean;

-- +goose Down
ALTER TABLE computers DROP COLUMN networks_now, DROP COLUMN on_mains;

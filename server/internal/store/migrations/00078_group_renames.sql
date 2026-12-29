-- The renames of groups made in the next state (server-core/03, decided 2026-12-29: the rights given by a group's
-- name follow the group): the next state's, in their order ({"from", "to"} each), and those a waiting draft sent from
-- it had then. When the state signed from that draft is kept, the names in the people's rights, the API tokens' units
-- and the SSO rules' units move with them, and a group gone from the state takes its rights with it.

-- +goose Up
ALTER TABLE next_states ADD COLUMN renames jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(renames) = 'array');
ALTER TABLE drafts ADD COLUMN renames jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(renames) = 'array');

-- +goose Down
ALTER TABLE drafts DROP COLUMN renames;
ALTER TABLE next_states DROP COLUMN renames;

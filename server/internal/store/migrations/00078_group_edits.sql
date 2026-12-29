-- The groups renamed and removed in the next state's editor (server-core/03, decided 2026-12-29: the rights given by
-- a group's name follow the group, and go only with an explicit removal): the next state's, in their order ({"id",
-- "from", "to"} each, no "to" for a removal), and those a waiting draft sent from it had then. When the state signed
-- from that draft is kept, those of them still waiting are done to the names in the people's rights, the API tokens'
-- units and the SSO rules' units, and no longer wait.

-- +goose Up
ALTER TABLE next_states ADD COLUMN group_edits jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(group_edits) = 'array');
ALTER TABLE drafts ADD COLUMN group_edits jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(group_edits) = 'array');

-- +goose Down
ALTER TABLE drafts DROP COLUMN group_edits;
ALTER TABLE next_states DROP COLUMN group_edits;

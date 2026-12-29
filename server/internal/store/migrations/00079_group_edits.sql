-- The groups renamed and removed in the next state's editor (server-core/03, decided again 2026-12-29: the rights
-- given by a group's name follow the group, and go only with an explicit removal), in place of 78's renames: the
-- next state's, in their order ({"id", "from", "to"} each, no "to" for a removal), and those a waiting draft sent
-- from it had then. When the state signed from that draft is kept, those of them still waiting are done to the names
-- in the people's rights, the API tokens' units and the SSO rules' units, and no longer wait. Renames waiting in 78's
-- column (none was released) aren't carried over. IF [NOT] EXISTS: a database that ran 78 as it was briefly written
-- (group_edits already, no renames) takes it too.

-- +goose Up
ALTER TABLE next_states DROP COLUMN IF EXISTS renames;
ALTER TABLE drafts DROP COLUMN IF EXISTS renames;
ALTER TABLE next_states ADD COLUMN IF NOT EXISTS group_edits jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(group_edits) = 'array');
ALTER TABLE drafts ADD COLUMN IF NOT EXISTS group_edits jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(group_edits) = 'array');

-- +goose Down
ALTER TABLE drafts DROP COLUMN IF EXISTS group_edits;
ALTER TABLE next_states DROP COLUMN IF EXISTS group_edits;
ALTER TABLE next_states ADD COLUMN IF NOT EXISTS renames jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(renames) = 'array');
ALTER TABLE drafts ADD COLUMN IF NOT EXISTS renames jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(renames) = 'array');

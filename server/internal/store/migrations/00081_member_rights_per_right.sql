-- A person's units per right (v1.5, part 44c-3; decided 2026-12-31): right_groups names, for a right in it, the groups
-- it is given over in place of the row's groups (the row's computers count for every right). The panel's form gives
-- every right the same units (none in it); an SSO sign-in names each right's groups, those of the rules that give it,
-- so rules joined never give a right over the units of a rule that gives another one ("statistics" over the units
-- of a rule giving "data"). The row's groups stay all its rights' together (the panel shows them; the groups' renames
-- and removals follow both).

-- +goose Up
ALTER TABLE member_rights ADD COLUMN right_groups jsonb NOT NULL DEFAULT '{}' CHECK (jsonb_typeof(right_groups) = 'object');

-- +goose Down
ALTER TABLE member_rights DROP COLUMN right_groups;

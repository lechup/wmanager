-- When a recovery key was last shown in the panel (v1.2, requirement 27b; decided 2026-12-05): a key shown is to be
-- changed, by a signed job the panel prepares; the computer's page says which keys were shown and not changed yet.

-- +goose Up
ALTER TABLE bitlocker_keys ADD COLUMN shown_at timestamptz;

-- +goose Down
ALTER TABLE bitlocker_keys DROP COLUMN shown_at;

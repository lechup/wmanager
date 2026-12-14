-- Drafts made together by one action of the panel (v1.3, requirement 31b: an employee leaving, a computer given):
-- wmanager-sign shows them as one and signs them one after the other, the security key's PIN asked once.

-- +goose Up
-- The drafts made together share a batch, in its order (place); a draft made alone has none
ALTER TABLE drafts ADD COLUMN batch uuid;
ALTER TABLE drafts ADD COLUMN place smallint NOT NULL DEFAULT 0;

-- +goose Down
ALTER TABLE drafts DROP COLUMN place;
ALTER TABLE drafts DROP COLUMN batch;

-- The BIOS update's state as the computer's agent gave it last (v1.4, part 33d-3c-2; docs/v1.4.md "Drivers and BIOS";
-- decided 2026-12-23: given at each change by a message of its own, not with the day's inventory): where the signed
-- job bios-update's mark stands and the agent's last outcome (agentproto.BIOSUpdateState, as JSON), and when the
-- server took it, shown on the computer's page, why there was no BIOS update.

-- +goose Up
ALTER TABLE computers ADD COLUMN bios_update jsonb, ADD COLUMN bios_update_at timestamptz,
    ADD CONSTRAINT computers_bios_update_at CHECK ((bios_update IS NULL) = (bios_update_at IS NULL));

-- +goose Down
ALTER TABLE computers DROP CONSTRAINT computers_bios_update_at, DROP COLUMN bios_update_at, DROP COLUMN bios_update;

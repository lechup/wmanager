-- Every enrolled computer has its equipment's record (v1.4, part 33c-1, decided 2026-12-19; docs/v1.4.md "33 Drivers
-- and BIOS"): its enrollment makes it from now on; a computer enrolled before without one gets it here, with the
-- serial number and model its inventory gives (a maker's placeholder none, as records.Serial keeps it; its next report
-- keeps them the inventory's, records.NoteInventory).

-- +goose Up
-- (the owner's rows are its tables' only with their RLS lifted: forced, a step changes none)
ALTER TABLE records NO FORCE ROW LEVEL SECURITY;
ALTER TABLE computers NO FORCE ROW LEVEL SECURITY;
ALTER TABLE inventories NO FORCE ROW LEVEL SECURITY;
INSERT INTO records (company_id, computer_id, serial, model, set_at)
SELECT s.company_id, s.id,
       CASE WHEN lower(s.serial) IN ('to be filled by o.e.m.', 'default string', 'system serial number', 'none', 'n/a',
                                     '0', '0123456789', '123456789', 'not specified', 'not applicable',
                                     'chassis serial number', 'invalid')
                 OR btrim(s.serial, '0 .-') = '' THEN ''
            ELSE left(s.serial, 100) END,
       left(s.model, 200), now()
FROM (SELECT c.id, c.company_id,
             btrim(regexp_replace(coalesce(i.inventory->'system'->>'serial', ''), '\s+', ' ', 'g')) AS serial,
             btrim(regexp_replace(coalesce(i.inventory->'system'->>'model', ''), '\s+', ' ', 'g')) AS model
      FROM computers c LEFT JOIN inventories i ON i.computer_id = c.id
      WHERE NOT EXISTS (SELECT 1 FROM records r WHERE r.computer_id = c.id)) s;
ALTER TABLE inventories FORCE ROW LEVEL SECURITY;
ALTER TABLE computers FORCE ROW LEVEL SECURITY;
ALTER TABLE records FORCE ROW LEVEL SECURITY;

-- +goose Down
-- (the records made stay: an administrator's to keep or remove)
SELECT 1;

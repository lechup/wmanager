-- SNMP of a network's watched devices (v1.4, part 38b-2; docs/v1.4.md "SNMP only to devices an administrator knows";
-- decided 2026-12-18: only a watched device is read): the secret an administrator picked for a device (one of the
-- network's SNMP secrets; a monitoring names it only while the company's newest signed state lists it for the network,
-- and only once the device's MAC address is known), when a monitoring last named it, and the device's newest try and
-- newest read: when the computer last tried and why nothing was read then, and what the device last gave
-- (agentproto.SNMPRead, without its reason). Only the newest are kept: a supply's level and a disk's use now are what
-- the device's page and its alerts need, not their history.

-- +goose Up
ALTER TABLE watched_devices
    ADD COLUMN snmp          text CHECK (snmp ~ '^[A-Za-z][A-Za-z0-9_]{0,63}$'), -- verify.CheckSecretName
    ADD COLUMN snmp_asked_at timestamptz,
    ADD COLUMN snmp_at       timestamptz,
    ADD COLUMN snmp_error    text CHECK (length(snmp_error) BETWEEN 1 AND 32),
    ADD COLUMN snmp_read     jsonb,
    ADD COLUMN snmp_read_at  timestamptz,
    ADD CONSTRAINT watched_devices_snmp_read CHECK ((snmp_read IS NULL) = (snmp_read_at IS NULL)),
    ADD CONSTRAINT watched_devices_snmp_error CHECK (snmp_error IS NULL OR snmp_at IS NOT NULL);

-- +goose Down
ALTER TABLE watched_devices
    DROP CONSTRAINT watched_devices_snmp_error,
    DROP CONSTRAINT watched_devices_snmp_read,
    DROP COLUMN snmp_read_at,
    DROP COLUMN snmp_read,
    DROP COLUMN snmp_error,
    DROP COLUMN snmp_at,
    DROP COLUMN snmp_asked_at,
    DROP COLUMN snmp;

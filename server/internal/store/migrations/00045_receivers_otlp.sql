-- The OpenTelemetry receivers (v1.3, requirement 21d; docs/siem.md): OTLP over HTTP, its JSON encoding, with the
-- headers the receiver wants (an API key), kept as the server's secret: the panel shows their names only.

-- +goose Up
ALTER TABLE receivers DROP CONSTRAINT receivers_kind_check;
ALTER TABLE receivers ADD CONSTRAINT receivers_kind_check CHECK (kind IN ('webhook', 'syslog', 'otlp'));
ALTER TABLE receivers ADD COLUMN headers jsonb NOT NULL DEFAULT '[]' CHECK (jsonb_typeof(headers) = 'array');

-- +goose Down
-- The forced row security holds the owner too: lifted while the OpenTelemetry receivers go (as 00044 does)
ALTER TABLE receivers NO FORCE ROW LEVEL SECURITY;
DELETE FROM receivers WHERE kind = 'otlp';
ALTER TABLE receivers FORCE ROW LEVEL SECURITY;
ALTER TABLE receivers DROP COLUMN headers;
ALTER TABLE receivers DROP CONSTRAINT receivers_kind_check;
ALTER TABLE receivers ADD CONSTRAINT receivers_kind_check CHECK (kind IN ('webhook', 'syslog'));

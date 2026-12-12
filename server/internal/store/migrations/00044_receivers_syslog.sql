-- The syslog receivers (v1.3, requirement 21c; docs/siem.md): syslog over TLS (RFC 5425, RFC 5424 messages), each
-- message the event's JSON or a CEF line; TLS checked against the system's roots or the receiver's own CA, and a client
-- certificate when the SIEM wants one: the server makes its key, valid a year, a new one made in one click.

-- +goose Up
ALTER TABLE receivers DROP CONSTRAINT receivers_kind_check;
ALTER TABLE receivers ADD CONSTRAINT receivers_kind_check CHECK (kind IN ('webhook', 'syslog'));
ALTER TABLE receivers ADD COLUMN format text NOT NULL DEFAULT 'json' CHECK (format IN ('json', 'cef'));
ALTER TABLE receivers ADD COLUMN ca text NOT NULL DEFAULT '';          -- PEM: the receiver's own CA ("": the system's roots)
ALTER TABLE receivers ADD COLUMN client_cert text NOT NULL DEFAULT ''; -- PEM: the certificate the server shows ("": none)
ALTER TABLE receivers ADD COLUMN client_key text NOT NULL DEFAULT '';  -- PEM: its key, the server's own
ALTER TABLE receivers ADD COLUMN client_until timestamptz;            -- the certificate's end
-- A syslog receiver's address is host:port, which can be shorter than any https:// one
ALTER TABLE receivers DROP CONSTRAINT receivers_url_check;
ALTER TABLE receivers ADD CONSTRAINT receivers_url_check
    CHECK (length(url) BETWEEN 9 AND 500 OR (kind = 'syslog' AND length(url) BETWEEN 3 AND 300));

-- +goose Down
ALTER TABLE receivers DROP COLUMN client_until;
ALTER TABLE receivers DROP COLUMN client_key;
ALTER TABLE receivers DROP COLUMN client_cert;
ALTER TABLE receivers DROP COLUMN ca;
ALTER TABLE receivers DROP COLUMN format;
-- The forced row security holds the owner too: lifted while the syslog receivers go (as 00031 does)
ALTER TABLE receivers NO FORCE ROW LEVEL SECURITY;
DELETE FROM receivers WHERE kind = 'syslog';
ALTER TABLE receivers FORCE ROW LEVEL SECURITY;
ALTER TABLE receivers DROP CONSTRAINT receivers_url_check;
ALTER TABLE receivers ADD CONSTRAINT receivers_url_check CHECK (length(url) BETWEEN 9 AND 500);
ALTER TABLE receivers DROP CONSTRAINT receivers_kind_check;
ALTER TABLE receivers ADD CONSTRAINT receivers_kind_check CHECK (kind IN ('webhook'));

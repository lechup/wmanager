-- +goose Up
-- The releases of wmanager the server keeps (stage 6b, docs/server.md "Releases"): fetched from GitHub, each with its
-- SHA256SUMS, SHA256SUMS.sig and release certificate, checked against each other, and the files the computers take
-- (the payload's ZIP, the agent), in parts. Not secret, not a company's: everyone reads them, the system writes. A
-- company's computers trust one only when its signed state names its certificate and its files' hashes.
CREATE TABLE releases (
    tag          text PRIMARY KEY CHECK (tag ~ '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'),
    prerelease   boolean NOT NULL,
    published_at timestamptz NOT NULL,
    sums         bytea NOT NULL,
    sig          bytea NOT NULL,
    cert         bytea NOT NULL,
    cert_hash    text NOT NULL CHECK (cert_hash ~ '^[0-9a-f]{64}$'),
    fetched_at   timestamptz NOT NULL
);
CREATE TABLE release_files (
    tag    text NOT NULL REFERENCES releases ON DELETE CASCADE,
    name   text NOT NULL,
    sha256 text NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    size   bigint NOT NULL,
    parts  integer NOT NULL,
    PRIMARY KEY (tag, name)
);
CREATE TABLE release_file_parts (
    tag  text NOT NULL,
    name text NOT NULL,
    n    integer NOT NULL CHECK (n >= 0),
    data bytea NOT NULL,
    PRIMARY KEY (tag, name, n),
    FOREIGN KEY (tag, name) REFERENCES release_files ON DELETE CASCADE
);
ALTER TABLE releases ENABLE ROW LEVEL SECURITY;
ALTER TABLE releases FORCE ROW LEVEL SECURITY;
ALTER TABLE release_files ENABLE ROW LEVEL SECURITY;
ALTER TABLE release_files FORCE ROW LEVEL SECURITY;
ALTER TABLE release_file_parts ENABLE ROW LEVEL SECURITY;
ALTER TABLE release_file_parts FORCE ROW LEVEL SECURITY;
CREATE POLICY releases_read ON releases FOR SELECT TO wmanager_runtime USING (true);
CREATE POLICY releases_system ON releases TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
CREATE POLICY release_files_read ON release_files FOR SELECT TO wmanager_runtime USING (true);
CREATE POLICY release_files_system ON release_files TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
CREATE POLICY release_file_parts_read ON release_file_parts FOR SELECT TO wmanager_runtime USING (true);
CREATE POLICY release_file_parts_system ON release_file_parts TO wmanager_runtime USING (wm_system()) WITH CHECK (wm_system());
GRANT SELECT, INSERT, UPDATE, DELETE ON releases, release_files, release_file_parts TO wmanager_runtime;

-- +goose Down
REVOKE ALL ON releases, release_files, release_file_parts FROM wmanager_runtime;
DROP TABLE release_file_parts;
DROP TABLE release_files;
DROP TABLE releases;

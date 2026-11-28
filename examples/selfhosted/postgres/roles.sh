#!/usr/bin/env bash
# The roles a newer kit needs beside those of PostgreSQL's first start (init.sh), made at every start, before the
# migrations (the service "roles" in docker-compose.yml): so a kit updated on an existing database gets them too.
#   wmanager_monitor   a group without login: what Grafana may read (the migrations grant it the computers' names and
#                      last contact, the companies' names; nothing else)
#   wmanager_grafana   Grafana's login, in wmanager_monitor only, with a few connections and a limit on its temporary
#                      files (which no role but a superuser can lift)
# Only the server's database is open to the roles that aren't superusers. The passwords are read from the secrets
# into password files in memory (tmpfs) and inside psql (\set with a backtick), never put on a command line or in
# the environment; Grafana's is set only when it doesn't sign in with it (a log of statements would show it).
set -euo pipefail
umask 077
pgpass() {   # <user> <secret>: a password file of psql for that user on this server
    local pw
    pw=$(cat "$2")
    printf 'postgres:5432:*:%s:%s\n' "$1" "$pw" > "/tmp/pgpass-$1"
}
pgpass postgres /run/secrets/postgres-password
pgpass wmanager_grafana /run/secrets/grafana-db-password
PGPASSFILE=/tmp/pgpass-postgres psql -q -v ON_ERROR_STOP=1 -h postgres --username postgres --dbname postgres <<'SQL'
SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wmanager_monitor') AS no_monitor \gset
\if :no_monitor
CREATE ROLE wmanager_monitor NOLOGIN;
\endif
SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wmanager_grafana') AS no_grafana \gset
\if :no_grafana
CREATE ROLE wmanager_grafana LOGIN NOSUPERUSER NOBYPASSRLS IN ROLE wmanager_monitor;
\endif
ALTER ROLE wmanager_grafana CONNECTION LIMIT 5;
ALTER ROLE wmanager_grafana SET temp_file_limit = '256MB';
ALTER ROLE wmanager_grafana SET statement_timeout = '30s';
GRANT CONNECT ON DATABASE wmanager TO wmanager_grafana;
REVOKE CONNECT, TEMPORARY ON DATABASE postgres, template1 FROM PUBLIC;
SQL
if ! PGPASSFILE=/tmp/pgpass-wmanager_grafana psql -q -w -h postgres --username wmanager_grafana --dbname wmanager \
        -c 'SELECT 1' >/dev/null 2>&1; then
    PGPASSFILE=/tmp/pgpass-postgres psql -q -v ON_ERROR_STOP=1 -h postgres --username postgres --dbname postgres <<'SQL'
\set grafana_pw `cat /run/secrets/grafana-db-password`
ALTER ROLE wmanager_grafana PASSWORD :'grafana_pw';
SQL
    echo "Set the password of wmanager_grafana (Grafana's role)."
fi

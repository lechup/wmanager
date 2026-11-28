#!/usr/bin/env bash
# The roles a newer kit needs beside those of PostgreSQL's first start (init.sh), made at every start, before the
# migrations (the service "roles" in docker-compose.yml): so a kit updated on an existing database gets them too.
#   wmanager_monitor   a group without login: what Grafana may read (the migrations grant it the computers' names and
#                      last contact, the companies' names; nothing else)
#   wmanager_grafana   Grafana's login, in wmanager_monitor only; a few connections and short queries, so even a
#                      Grafana taken over can't keep the server from its database
# The passwords are read from the secrets inside psql (\set with a backtick), never put on a command line.
set -euo pipefail
PGPASSWORD=$(cat /run/secrets/postgres-password)
export PGPASSWORD
psql -v ON_ERROR_STOP=1 -h postgres --username postgres --dbname postgres <<'SQL'
\set grafana_pw `cat /run/secrets/grafana-db-password`
SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wmanager_monitor') AS no_monitor \gset
\if :no_monitor
CREATE ROLE wmanager_monitor NOLOGIN;
\endif
SELECT NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wmanager_grafana') AS no_grafana \gset
\if :no_grafana
CREATE ROLE wmanager_grafana LOGIN NOSUPERUSER NOBYPASSRLS IN ROLE wmanager_monitor;
\endif
ALTER ROLE wmanager_grafana PASSWORD :'grafana_pw' CONNECTION LIMIT 5;
ALTER ROLE wmanager_grafana SET statement_timeout = '30s';
GRANT CONNECT ON DATABASE wmanager TO wmanager_grafana;
SQL

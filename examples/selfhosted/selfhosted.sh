#!/usr/bin/env bash
# wmanager: Grafana and Loki of your own, on a server with Docker (docs/monitoring.md: Hosting Grafana and Loki yourself),
# and wmanager-server with its PostgreSQL (docs/server.md). Run it in this folder, with ../grafana next to it (as in the
# repository).
#
#   ./selfhosted.sh init                   the server's names, the e-mail for the certificates; writes .env (with a
#                                          Grafana admin password) and secrets/ (the database's passwords), copies
#                                          the dashboards
#   ./selfhosted.sh add-company <name> <id>
#                                          a company of wmanager-server in Grafana: its Loki tenant is its id there
#                                          (the panel's company page, "Logs"), where the server passes its computers'
#                                          logs; a Grafana data source and its alert rules (the computers hold no
#                                          Loki login: their logs go through the server)
#   ./selfhosted.sh list                   the companies and their tenants
#   ./selfhosted.sh create-owner <e-mail>  the owner of wmanager-server, once it runs; asks for the password (or reads
#                                          one line from a pipe)
#   ./selfhosted.sh backup                 a dump of wmanager-server's database, and a tar of the files added with
#                                          wmanager-sign add-file, into backups/ (only you can read them); then those
#                                          older than WMANAGER_BACKUP_KEEP_DAYS (30; 0 keeps all) deleted
#   ./selfhosted.sh restore <file>         put a dump back: stops wmanager-server, replaces its database, starts it
#   ./selfhosted.sh upgrade-postgres       after an update of the kit to a new major version of PostgreSQL (init says
#                                          so): a backup, then the data moved to the new major and checked, the old
#                                          major's files kept beside it (docs/postgres-major.md)
#   ./selfhosted.sh upgrade-postgres back    back to the old major's files, a dump of the new one first; then the
#                                          previous kit
#   ./selfhosted.sh upgrade-postgres forget  the old major's files removed, once the server is checked
#   ./selfhosted.sh agent [vX.Y.Z]         the signed wmanager-agent.exe of this kit's release (../../VERSION) or the
#                                          one given, from the release, checked against its SHA256SUMS (and again
#                                          each time): what the server tags for a company's installer (init does
#                                          it too, and goes on without it when it can't)
#
# A company's name is Grafana's (2 to 35 letters, digits, . _ -; the panel's is a good one); file names and identifiers
# use it in lower case with . and _ as -.
# Then docker compose up -d (after add-company: docker compose restart grafana). init takes its answers from
# GRAFANA_DOMAIN, PANEL_DOMAIN and ACME_EMAIL when they are set. Needs docker, openssl and python3, and curl for the
# agent.
set -euo pipefail

die() { echo "ERROR: $*" >&2; exit 1; }

# Grafana and Loki run as users of their own in the containers: what this writes must be readable to them (.env not)
umask 022
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
# The companies: "<name> <tenant>" a line (an older kit kept them in caddy/, with the computers' Loki logins)
tenants=companies
[[ -f caddy/tenants && ! -e $tenants ]] && mv caddy/tenants "$tenants"

# The company's name in addresses, file names and Grafana identifiers
slug() { printf '%s' "$1" | tr 'A-Z._' 'a-z--'; }
# 35 at most: its Grafana data source's uid, loki-<name>, has 40 at most (Grafana 12 refuses a longer one)
valid_name() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]{1,34}$ && $1 =~ [A-Za-z] && $1 != *. ]]; }
# A kit before 2026-12-29 took names of up to 40 characters: Grafana 12 and later refuse the data source of one over
# 35 and don't start. Each such company named, with how to rename it (its tenant, so its logs, kept)
long_names() {
    local name tenant id found=0
    [[ -f $tenants ]] || return 0
    while read -r name tenant; do
        (( ${#name} > 35 )) || continue
        id=$(slug "$name")
        echo "ERROR: company $name (${#name} characters, 35 at most): Grafana refuses its data source's uid loki-$id" \
            "(over 40 characters) and won't start. Rename it, keeping its tenant and so its logs: remove its line from" \
            "$tenants, grafana/provisioning/datasources/$id.yaml and grafana/provisioning/alerting/$id.yaml, then" \
            "./selfhosted.sh add-company <a name of 35 characters at most> $tenant" >&2
        found=1
    done < "$tenants"
    return "$found"
}

# The database's passwords and connection strings, as Docker secrets: a folder only you can open, with files the
# containers' own users can read. Kept when they are there.
secret_files=(postgres-password owner-password server-password database-url migrate-database-url)
write_secrets() {
    local f have=0
    for f in "${secret_files[@]}"; do [[ -f secrets/$f ]] && have=$((have + 1)); done
    if (( have == ${#secret_files[@]} )); then
        add_secrets
        chmod 444 secrets/*   # Docker gives the files to the containers with these rights
        return
    fi
    (( have == 0 )) || die "secrets/ is incomplete (${have} of ${#secret_files[@]} files): restore it, or start anew without it and without the volume postgres-data"
    (umask 077; mkdir -p secrets)
    chmod 700 secrets
    local pg owner server
    pg=$(openssl rand -hex 24); owner=$(openssl rand -hex 24); server=$(openssl rand -hex 24)
    printf '%s' "$pg" > secrets/postgres-password
    printf '%s' "$owner" > secrets/owner-password
    printf '%s' "$server" > secrets/server-password
    printf 'postgres://wmanager:%s@postgres:5432/wmanager?sslmode=disable' "$server" > secrets/database-url
    printf 'postgres://wmanager_owner:%s@postgres:5432/wmanager?sslmode=disable' "$owner" > secrets/migrate-database-url
    add_secrets
    # Without swarm, Docker gives these files to the containers as they are: their users (not you) must read them.
    # The folder keeps everyone else out.
    chmod 444 secrets/*
    echo "Written secrets/ (the database's passwords; only you can open the folder)."
}

# The secrets a newer kit added, made when they aren't there (the service "roles" sets their roles' passwords)
add_secrets() {
    if [[ ! -f secrets/grafana-db-password ]]; then
        chmod 700 secrets
        (umask 077; openssl rand -hex 24 | tr -d '\n' > secrets/grafana-db-password)
        echo "Added secrets/grafana-db-password (Grafana's role on the database)."
    fi
}

# The signed agent of a release (this kit's, ../../VERSION, or the one given), from the release (WMANAGER_RELEASES,
# https or file only; the project's GitHub releases by default), checked against the release's SHA256SUMS before it
# is kept, and again each time: the server tags this file for the companies' installers, and never signs one
# itself. The sums prove the files whole, not who made them: the source and the certificate's fingerprint are said,
# to compare with the release's page. Each file is replaced whole, the version last, while the server reads the
# folder.
cmd_agent() {
    local version=${1:-} base=${WMANAGER_RELEASES:-https://github.com/lechup/wmanager/releases/download} tmp f
    [[ $base == https://* || $base == file://* ]] || die "WMANAGER_RELEASES must be https:// (or file:// for a test)"
    [[ ! -L agent ]] || die "agent/ is a link: make it a folder"
    mkdir -p agent
    [[ -w agent ]] || die "agent/ can't be written (made by Docker as root?): sudo chown $(id -un) agent"
    if [[ -z $version && -f ../../VERSION ]]; then
        version=$(tr -d '\r\n' < ../../VERSION)
    elif [[ -z $version && -f agent/VERSION ]]; then
        version=$(cat agent/VERSION) # a checkout: the release fetched before, checked again
    elif [[ -z $version ]]; then
        echo "No ../../VERSION (this kit isn't from a release): no agent fetched; give the release: ./selfhosted.sh agent vX.Y.Z."
        return
    fi
    [[ $version =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "not a release's version: $version"
    for f in wmanager-agent.exe release-certificate.cer VERSION want; do
        [[ ! -L agent/$f ]] || die "agent/$f is a link"
    done
    # Kept already: checked again, its files whole; one that changed is no longer said to be kept
    if [[ -f agent/VERSION && $(cat agent/VERSION) == "$version" && -f agent/want ]] &&
        (cd agent && [[ $(wc -l < want) == 2 ]] && sha256sum -c --quiet want >/dev/null 2>&1); then
        return
    fi
    if [[ -f agent/VERSION ]]; then
        rm -f agent/VERSION
        echo "The agent kept in agent/ is not the release's as fetched (changed, or another version): fetching it again."
    fi
    command -v curl >/dev/null || die "curl not found"
    tmp=$(mktemp -d agent/.fetch.XXXXXX)
    trap 'rm -rf "$tmp"' EXIT
    for f in SHA256SUMS wmanager-agent.exe release-certificate.cer; do
        if ! curl -fsSL --proto '=https,file' --connect-timeout 20 --max-time 900 "$base/$version/$f" -o "$tmp/$f"; then
            rm -rf "$tmp"
            die "couldn't fetch $f of $version from $base"
        fi
    done
    if ! (cd "$tmp" && grep -E '^[0-9a-f]{64}  (wmanager-agent\.exe|release-certificate\.cer)$' SHA256SUMS > want &&
        [[ $(wc -l < want) == 2 ]] && sha256sum -c --quiet want); then
        rm -rf "$tmp"
        die "the agent of $version doesn't match the release's SHA256SUMS: nothing kept"
    fi
    chmod 0644 "$tmp/wmanager-agent.exe" "$tmp/release-certificate.cer" "$tmp/want"
    printf '%s' "$version" > "$tmp/VERSION"
    chmod 0644 "$tmp/VERSION"
    rm -f agent/VERSION # the version last: until then, none is said to be kept
    for f in want release-certificate.cer wmanager-agent.exe VERSION; do
        mv -f "$tmp/$f" "agent/$f"
    done
    rm -rf "$tmp"
    trap - EXIT
    echo "Fetched the signed wmanager-agent.exe of $version into agent/, from $base."
    echo "Its signing certificate: SHA-256 $(sha256sum agent/release-certificate.cer | cut -c1-64) (compare with the release's page)."
}

cmd_init() {
    for c in docker openssl python3; do command -v "$c" >/dev/null || die "$c not found"; done
    local f
    for f in wmanager-dashboard.json wmanager-server-dashboard.json wmanager-server-alerts.yaml wmanager-alerts.yaml; do
        [[ -f ../grafana/$f ]] || die "../grafana/$f not found: keep this folder next to examples/grafana"
    done
    long_names || die "a company name too long for Grafana (above): rename it, then run ./selfhosted.sh init again"
    mkdir -p grafana/provisioning/datasources grafana/provisioning/alerting grafana/dashboards
    touch "$tenants"
    cp ../grafana/wmanager-dashboard.json grafana/dashboards/
    # wmanager-server's tenant: the heads of its audit log (docs/server.md)
    cat > grafana/provisioning/datasources/wmanager-server.yaml <<'EOF'
# The Loki tenant of wmanager-server: the heads of its audit log (selfhosted.sh init)
apiVersion: 1
datasources:
  - name: Loki wmanager-server
    uid: loki-wmanager-server
    type: loki
    access: proxy
    url: http://loki:3100
    jsonData:
      httpHeaderName1: X-Scope-OrgID
    secureJsonData:
      httpHeaderValue1: 'wmanager-server'
EOF
    # wmanager-server's database, read by Grafana's own role: the computers' last contact (docs/server.md)
    cp ../grafana/wmanager-server-dashboard.json grafana/dashboards/
    cat > grafana/provisioning/datasources/wmanager-server-db.yaml <<'EOF'
# wmanager-server's database, as Grafana's own role (wmanager_grafana): it reads only the computers' names and last
# contact and the companies' names (selfhosted.sh init)
apiVersion: 1
datasources:
  - name: wmanager-server database
    uid: pg-wmanager-server
    type: grafana-postgresql-datasource
    access: proxy
    url: postgres:5432
    user: wmanager_grafana
    jsonData:
      database: wmanager
      sslmode: disable
      postgresVersion: 1500
      # The role takes 5 connections at most
      maxOpenConns: 2
      maxIdleConns: 2
      connMaxLifetime: 14400
    secureJsonData:
      password: $__file{/run/secrets/grafana-db-password}
EOF
    cp ../grafana/wmanager-server-alerts.yaml grafana/provisioning/alerting/wmanager-server.yaml
    chmod -R a+rX loki.yaml loki-overrides.yaml Caddyfile grafana postgres   # a checkout made with umask 077 too (nothing secret in them)
    # The agent for installers, in a process of its own (so that each of its steps stops it): a server without the
    # internet is set up all the same, and gets it later
    "$here/selfhosted.sh" agent || echo "Warning: no agent fetched (above); the panel makes no installer until ./selfhosted.sh agent does."
    write_secrets
    if [[ -f .env ]]; then
        if ! grep -q '^PANEL_DOMAIN=' .env; then
            local panel=${PANEL_DOMAIN:-}
            [[ -n $panel ]] || read -rp "Name for wmanager-server's panel (e.g. wm.example.com): " panel
            [[ $panel =~ ^[A-Za-z0-9.-]+$ ]] || die "a server name: letters, digits, dots and dashes"
            echo "PANEL_DOMAIN=$panel" >> .env
            echo "Added PANEL_DOMAIN to .env."
        fi
        echo ".env is there already; kept. The dashboard is copied again."
        pg_init_check
        return
    fi
    local grafana=${GRAFANA_DOMAIN:-} panel=${PANEL_DOMAIN:-} email=${ACME_EMAIL:-}
    [[ -n $grafana ]] || read -rp "Name for Grafana (e.g. grafana.example.com): " grafana
    [[ -n $panel ]] || read -rp "Name for wmanager-server's panel (e.g. wm.example.com): " panel
    [[ -n $email ]] || read -rp "E-mail for the certificates (Let's Encrypt): " email
    [[ $grafana =~ ^[A-Za-z0-9.-]+$ && $panel =~ ^[A-Za-z0-9.-]+$ ]] ||
        die "a server name: letters, digits, dots and dashes"
    [[ $email == *@* ]] || die "an e-mail address, please"
    (umask 077; {
        echo "# wmanager: Grafana and Loki of your own, and wmanager-server (selfhosted.sh init). Both names must point"
        echo "# to this server."
        echo "GRAFANA_DOMAIN=$grafana"
        echo "PANEL_DOMAIN=$panel"
        echo "ACME_EMAIL=$email"
        echo "GRAFANA_ADMIN_PASSWORD=$(openssl rand -hex 16)"
        echo "# E-mail for the alerts, the companies' (wmanager-server) and Grafana's (Alerting > Contact points):"
        echo "# SMTP_ENABLED=true, e.g. SMTP_HOST=smtp.example.com:587, and SMTP_FROM; SMTP_TLS=none for a relay"
        echo "# without STARTTLS on the server's network (tls on port 465 by itself)"
        echo "SMTP_ENABLED=false"
        echo "SMTP_HOST="
        echo "SMTP_USER="
        echo "SMTP_PASSWORD="
        echo "SMTP_FROM="
        echo "SMTP_TLS="
        echo "# How long Loki keeps the computers' logs (its retention_period: e.g. 90d, 365d); each company chooses its"
        echo "# own period up to it in the panel"
        echo "WMANAGER_LOKI_KEEP=90d"
        echo "# How long ./selfhosted.sh backup keeps the backups in backups/, in days (0 keeps all): what the server"
        echo "# deleted stays in them until then"
        echo "WMANAGER_BACKUP_KEEP_DAYS=30"
    } > .env)
    echo "Written .env (readable by you only). Grafana: https://$grafana, user admin, the password in .env."
    echo "Next: docker compose up -d, then ./selfhosted.sh create-owner <e-mail> (the panel: https://$panel); for each"
    echo "company made in the panel, ./selfhosted.sh add-company <name> <its id>"
}

# A company of wmanager-server: the server passes its computers' logs to the tenant of its id
cmd_add_company() {
    local name=$1 server_id=$2
    valid_name "$name" || die "a company name: 2 to 35 letters, digits, . _ -, with a letter ('$name')"
    [[ -f .env && -f $tenants ]] || die "run ./selfhosted.sh init first"
    local id
    id=$(slug "$name")
    awk -v s="$id" '{ n = tolower($1); gsub(/[._]/, "-", n) } n == s { found = 1 } END { exit !found }' "$tenants" &&
        die "there is a company $name already (or one whose name differs only in case, . or _)"
    server_id=$(printf '%s' "$server_id" | tr 'A-F' 'a-f')
    [[ $server_id =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] ||
        die "the company's id on wmanager-server, as its page in the panel gives it (Logs): 8-4-4-4-12 hex digits ('$2')"
    awk -v t="$server_id" '$2 == t { found = 1 } END { exit !found }' "$tenants" &&
        die "the tenant $server_id is another company's already (./selfhosted.sh list)"
    echo "$name $server_id" >> "$tenants"
    grafana_company "$name" "$id" "$server_id"
    echo "Company $name of wmanager-server: Loki tenant $server_id, where the server passes its computers' logs"
    echo "(WMANAGER_LOKI_URL, set by this kit)."
    echo "Then: docker compose restart grafana"
}

# Grafana: a Loki data source of the company's tenant, and the alert rules of ../grafana on it
grafana_company() {
    local name=$1 id=$2 tenant=$3
    cat > "grafana/provisioning/datasources/$id.yaml" <<EOF
# The Loki tenant of $name (selfhosted.sh add-company)
apiVersion: 1
datasources:
  - name: Loki $name
    uid: loki-$id
    type: loki
    access: proxy
    url: http://loki:3100
    jsonData:
      httpHeaderName1: X-Scope-OrgID
    secureJsonData:
      httpHeaderValue1: '$tenant'
EOF
    python3 - "$name" "$id" ../grafana/wmanager-alerts.yaml "grafana/provisioning/alerting/$id.yaml" <<'PY'
import hashlib, re, sys
name, id, source, target = sys.argv[1:5]
company = hashlib.sha1(name.encode()).hexdigest()[:8]   # rule uids: at most 40 characters
text = open(source).read()
interval = re.search(r'^\s*interval:\s*(\S+)', text, re.M).group(1)
out = [f'# The wmanager alert rules (../grafana/wmanager-alerts.yaml) on the Loki tenant of {name} (selfhosted.sh add-company)',
       'apiVersion: 1', 'groups:', '  - orgId: 1', f'    name: wmanager {name}', '    folder: wmanager', f'    interval: {interval}', '    rules:']
def q(s): return "'" + s.replace("'", "''") + "'"
for block in re.split(r'\n\s*- alert: ', text)[1:]:
    title = block.split('\n', 1)[0].strip()
    expr = re.search(r'^\s*expr: (.+)$', block, re.M).group(1).strip()
    wait = re.search(r'^\s*for: (\S+)', block, re.M)
    severity = re.search(r'^\s*severity: (\S+)', block, re.M).group(1)
    summary = re.search(r"^\s*summary: '(.*)'$", block, re.M).group(1).replace("''", "'")
    out += [f'      - uid: wm-{company}-{title.lower().removeprefix("wmanager")[:24]}',
            f'        title: {q(name + ": " + title)}',
            '        condition: C',
            '        data:',
            '          - refId: A',
            '            relativeTimeRange: {from: 600, to: 0}',
            f'            datasourceUid: loki-{id}',
            f'            model: {{refId: A, expr: {q(expr)}, queryType: instant, instant: true}}',
            '          - refId: C',
            '            datasourceUid: __expr__',
            '            model: {refId: C, type: threshold, expression: A, conditions: [{evaluator: {type: gt, params: [0]}}]}',
            '        noDataState: OK',
            '        execErrState: Error',
            f'        for: {wait.group(1) if wait else "0s"}',
            f'        labels: {{severity: {severity}, company: {name}}}',
            f'        annotations: {{summary: {q(summary)}}}']
open(target, 'w').write('\n'.join(out) + '\n')
PY
}

# wmanager-server's owner. The password is typed at the terminal (or one line comes from a pipe); it never goes on a
# command line.
cmd_create_owner() {
    local email=$1 tty=()
    [[ -t 0 ]] || tty=(-T)
    docker compose exec "${tty[@]}" wmanager /usr/local/bin/wmanager-server create-owner "$email"
}

# backups/.lock, held by a backup and by a restore: a restore never swaps the database under a backup's pg_dump, and
# a backup started meanwhile (cron's) waits for the restore to end, up to an hour
lock() {
    command -v flock >/dev/null || die "flock not found (util-linux)"
    (umask 077; mkdir -p backups)
    exec 9> backups/.lock
    flock "$@" 9
}

# A dump of wmanager-server's database (custom format, with its roles' ownership), readable by you only
cmd_backup() {
    lock -w 3600 || die "a restore has held backups/.lock for an hour: no backup made"
    backup_now ""
    prune_backups "$backup_file" "${backup_file%.dump}.files.tar"
}

# The backup itself, backups/.lock held: <suffix> after the time in its name (upgrade-postgres's -pg<major>). Sets
# backup_file.
backup_now() {
    local file
    file=backups/wmanager-$(date -u +%Y%m%dT%H%M%SZ)$1.dump
    # Written aside first: a dump that fails half-way never looks like a backup
    if ! (umask 077; docker compose exec -T postgres pg_dump --username postgres --format custom wmanager > "$file.partial"); then
        rm -f "$file.partial"
        die "pg_dump failed"
    fi
    [[ -s $file.partial ]] || { rm -f "$file.partial"; die "the dump is empty"; }
    # The files added with wmanager-sign add-file, as a tar of the volume files-data, next to the dump
    local files=${file%.dump}.files.tar
    # (from the container even when it is stopped, when a backup is most wanted)
    if ! (umask 077; docker cp "$(docker compose ps -aq wmanager)":/var/lib/wmanager/files/. - > "$files.partial"); then
        rm -f "$file.partial" "$files.partial"
        die "copying the files added with add-file failed"
    fi
    mv "$files.partial" "$files"
    mv "$file.partial" "$file"
    echo "Written $file. Keep a copy off this server (it holds the secrets' values the server keeps)."
    echo "Written $files: the files added with wmanager-sign add-file. Keep it with the dump."
    backup_file=$file
}

# The backups older than WMANAGER_BACKUP_KEEP_DAYS (the environment's, else .env's; 30 by default, 0 keeps all) are
# deleted, never the two just written: what the server deleted stays in a backup until then (docs/server.md). A
# .partial of a backup cut short goes after a day (a running backup holds backups/.lock: none is running).
prune_backups() {
    local keep=${WMANAGER_BACKUP_KEEP_DAYS:-} old n=0
    if [[ -z $keep && -f .env ]]; then keep=$(sed -n 's/^WMANAGER_BACKUP_KEEP_DAYS=//p' .env | tail -1); fi
    keep=${keep:-30}
    [[ $keep =~ ^[0-9]{1,5}$ ]] || die "WMANAGER_BACKUP_KEEP_DAYS: a number of days, 0 to keep all ('$keep'); nothing deleted"
    keep=$((10#$keep))
    if (( keep > 0 )); then
        while IFS= read -r -d '' old; do
            [[ $old == "$1" || $old == "$2" ]] && continue
            rm -f -- "$old" && n=$((n + 1))
        done < <(find backups -maxdepth 1 -type f \( -name 'wmanager-*.dump' -o -name 'wmanager-*.files.tar' \) \
            -mmin "+$((keep * 1440))" -print0)
        echo "Backups are kept $keep days (WMANAGER_BACKUP_KEEP_DAYS): $n older files deleted. Copies kept elsewhere need the same limit."
    fi
    find backups -maxdepth 1 -type f -name '*.partial' -mmin +1440 -delete
}

sql() { docker compose exec -T postgres psql -v ON_ERROR_STOP=1 --username postgres --dbname postgres -q "$@"; }

# Into a database of its own first, as the owner of the tables and in one transaction: a dump that doesn't restore
# leaves the database in use as it was. Then the two change places, in one transaction: there is always a database
# wmanager, the one before or the dump's. The one before stays as wmanager_old; the older wmanager_old is dropped
# only once the swap worked. Whatever ends the restore once the server and Grafana are stopped starts them again.
cmd_restore() {
    local file=$1
    [[ -s $file ]] || die "no dump $file"
    lock -n || die "a backup is running (backups/.lock): restore once it has ended"
    sql -c "DROP DATABASE IF EXISTS wmanager_new WITH (FORCE)" -c "CREATE DATABASE wmanager_new OWNER wmanager_owner" \
        -c "REVOKE ALL ON DATABASE wmanager_new FROM PUBLIC" -c "GRANT CONNECT ON DATABASE wmanager_new TO wmanager" \
        -c "GRANT CONNECT ON DATABASE wmanager_new TO wmanager_grafana"
    if ! docker compose exec -T postgres pg_restore --username postgres --role wmanager_owner --single-transaction \
            --exit-on-error --dbname wmanager_new < "$file"; then
        sql -c "DROP DATABASE IF EXISTS wmanager_new WITH (FORCE)"
        die "$file didn't restore; the database in use is as it was"
    fi
    # Grafana too: it reads the computers' last contact, and a database in use can't be renamed. The start again set
    # before the stop: a stop cut short (Ctrl-C, one of the two not stopping) leaves nothing stopped behind
    trap 'docker compose up -d wmanager grafana' EXIT
    docker compose stop wmanager grafana
    # Sessions still on the two (a psql of yours, a backend of a client just stopped) are ended right before the
    # renames, which would otherwise wait 5 seconds for them and fail
    if ! sql <<'SQL'
DROP DATABASE IF EXISTS wmanager_old_gone WITH (FORCE);
BEGIN;
SELECT count(pg_terminate_backend(pid)) AS ended FROM pg_stat_activity
    WHERE datname IN ('wmanager', 'wmanager_old', 'wmanager_new') AND pid <> pg_backend_pid() \gset
SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = 'wmanager_old') AS have_old \gset
\if :have_old
ALTER DATABASE wmanager_old RENAME TO wmanager_old_gone;
\endif
ALTER DATABASE wmanager RENAME TO wmanager_old;
ALTER DATABASE wmanager_new RENAME TO wmanager;
COMMIT;
SQL
    then
        die "the databases didn't change places (above): the database in use is as it was, the dump's stays as wmanager_new; wmanager-server and Grafana are started again"
    fi
    sql -c "DROP DATABASE IF EXISTS wmanager_old_gone WITH (FORCE)" ||
        echo "Warning: the restore before this one's database (wmanager_old_gone) wasn't dropped; drop it by hand." >&2
    # The files added with add-file, kept by their hash: those of the backup are put back next to any added since
    # (into the volume itself: the container's own files are read-only)
    local files=${file%.dump}.files.tar
    if [[ -s $files ]]; then
        docker cp -a - "$(docker compose ps -aq wmanager)":/var/lib/wmanager/files < "$files" ||
            echo "Warning: $files didn't copy back; the database is restored, the files added with add-file may be missing." >&2
    else
        echo "Warning: no $files next to the dump; the files added with add-file are as they were." >&2
    fi
    docker compose up -d wmanager grafana
    trap - EXIT
    echo "Restored $file; wmanager-server and Grafana started again. The database before it is kept as wmanager_old until the next restore."
    echo "The audit heads in Loki newer than the dump no longer match: an older dump ends before them."
}

# --- PostgreSQL's major version (docs/postgres-major.md) --------------------------------------------------------------
# The image of each older major a kit has run, to read its data once more for a move to the kit's major: pinned as the
# kit's images are (tests/ci/check-pins.sh) and moved by hand, as Dependabot doesn't read this file (any of the major's
# minor versions opens its files)
declare -A pg_images=(
    [17]=postgres:17.12@sha256:00bac32e99d4924150fa2a55aa5ae7ef0cea493b04f9484af55219ca20152a57
)

# The compose files in use, as docker compose's -f options (cf): COMPOSE_FILE from the environment or .env, else
# docker-compose.yml
set_compose_files() {
    local list=${COMPOSE_FILE:-} f
    if [[ -z $list && -f .env ]]; then list=$(sed -n 's/^COMPOSE_FILE=//p' .env | tail -1); fi
    cf=()
    local IFS=${COMPOSE_PATH_SEPARATOR:-:}
    for f in ${list:-docker-compose.yml}; do cf+=(-f "$f"); done
}
# docker compose with the kit's files and, when given (not ''), one of this command's own after them
kit_compose() {
    local extra=$1
    shift
    if [[ -n $extra ]]; then docker compose "${cf[@]}" -f "$extra" "$@"; else docker compose "${cf[@]}" "$@"; fi
}

# The kit's PostgreSQL image (its service postgres), its major version and the volume postgres-data's name, from
# compose's own configuration (the project's name and any other compose file taken into account)
pg_config() {
    set_compose_files
    local conf
    conf=$(docker compose "${cf[@]}" config --format json) || return 1
    read -r pg_image pg_volume < <(printf '%s' "$conf" | python3 -c 'import json, sys
d = json.load(sys.stdin)
print(d["services"]["postgres"]["image"], d["volumes"]["postgres-data"]["name"])') || return 1
    pg_major=${pg_image#postgres:}
    pg_major=${pg_major%%[.@-]*}
    [[ $pg_major =~ ^[0-9]+$ ]] || die "the kit's PostgreSQL image ($pg_image) names no major version"
}
pg_setup() {
    pg_config || die "docker compose config failed (above): run ./selfhosted.sh init first"
    # Checked first: a docker run with a volume not there would make it, without compose's labels
    docker volume inspect "$pg_volume" >/dev/null 2>&1 || die "no volume $pg_volume: no PostgreSQL data of this kit's"
}

# Shell commands, as root in a container of the kit's PostgreSQL image with the volume at /v (nothing of PostgreSQL
# started, no network)
on_volume() {
    docker run --rm --label "com.docker.compose.project.working_dir=$here" --network none -v "$pg_volume:/v" \
        --entrypoint sh "$pg_image" -c "$1"
}
# What the volume holds: pg_old, the newest older major's data there (none), and pg_where, where (top: the volume's
# top, as 17 kept it; or <major>/docker, as 18 and later keep it); pg_docker 1 when the kit's major's folder holds a
# database; pg_new and pg_undone 1 when <major>/new (a move's) and <major>/undone (back's) are there
pg_state() {
    local out
    out=$(on_volume "
        old=none where=-
        if [ -s /v/PG_VERSION ]; then old=\$(cat /v/PG_VERSION); where=top; fi
        for f in /v/*/docker/PG_VERSION; do
            [ -s \"\$f\" ] || continue
            m=\$(cat \"\$f\")
            if [ \"\$m\" -lt $pg_major ] && { [ \$old = none ] || [ \"\$m\" -gt \"\$old\" ]; }; then old=\$m where=\$m/docker; fi
        done
        d=0; [ -s /v/$pg_major/docker/PG_VERSION ] && d=1
        n=0; [ -e /v/$pg_major/new ] && n=1
        u=0; [ -e /v/$pg_major/undone ] && u=1
        echo \$old \$where \$d \$n \$u") || die "couldn't read the volume $pg_volume"
    read -r pg_old pg_where pg_docker pg_new pg_undone <<< "$out"
    [[ $pg_old == none || $pg_old =~ ^[0-9]+$ ]] || die "the volume's PG_VERSION reads '$pg_old'"
}

# In init, after an update of the kit: an older major's data in the volume stops it, its files kept beside the new
# major's are mentioned
pg_init_check() {
    [[ -f .env ]] || return 0
    pg_config 2>/dev/null || return 0
    docker volume inspect "$pg_volume" >/dev/null 2>&1 || return 0
    pg_state
    if [[ $pg_old != none && $pg_docker == 0 ]]; then
        die "the volume $pg_volume holds PostgreSQL $pg_old's data and the kit runs $pg_major, which can't open it: run ./selfhosted.sh upgrade-postgres (a backup first, then the move; docs/postgres-major.md)"
    fi
    if [[ $pg_old != none || $pg_undone == 1 ]]; then
        echo "PostgreSQL ${pg_old/none/$pg_major}'s files are kept in the volume beside $pg_major's database: once the server is checked, ./selfhosted.sh upgrade-postgres forget removes them."
    fi
}

pg_query() {   # <database> <SQL>: one value
    docker compose "${cf[@]}" exec -T postgres psql -qAtX -v ON_ERROR_STOP=1 --username postgres --dbname "$1" -c "$2"
}
# Each table's exact row count in the database wmanager, a line each ("<schema>.<table> <rows>"), in order
pg_counts() {
    docker compose "${cf[@]}" exec -T postgres psql -qAtX -v ON_ERROR_STOP=1 --username postgres --dbname wmanager <<'SQL'
SELECT format('SELECT %L || '' '' || count(*) FROM %I.%I', schemaname || '.' || tablename, schemaname, tablename)
FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema') ORDER BY 1 \gexec
SQL
}

# The move (docs/postgres-major.md): the older major's files stay where they are; the kit's major is built beside them
# in <major>/new, which compose never uses, the dump of the older restored there and each table's rows counted in
# both; only then <major>/new becomes <major>/docker, by one rename. Until that rename the kit's image refuses to
# start (the older data, its own folder empty), so a move cut short never leaves the kit an empty database.
cmd_upgrade_postgres() {
    pg_setup
    pg_state
    if [[ $pg_old == none ]]; then
        [[ $pg_docker == 1 ]] && { echo "PostgreSQL's data is $pg_major's already: nothing to move."; return; }
        die "no PostgreSQL data in the volume $pg_volume to move"
    fi
    [[ $pg_docker == 0 ]] ||
        die "moved already: $pg_major/docker holds the database, $pg_old's files kept beside it (./selfhosted.sh upgrade-postgres forget removes them, back goes back to them)"
    [[ $pg_undone == 0 ]] ||
        die "$pg_major/undone, left by upgrade-postgres back, is in the volume: ./selfhosted.sh upgrade-postgres forget removes it, then run this again"
    local old_image=${pg_images[$pg_old]:-} old_mount=/var/lib/postgresql
    [[ -n $old_image ]] || die "no image of PostgreSQL $pg_old pinned in selfhosted.sh (pg_images): take a kit that names one"
    [[ $pg_where == top ]] && old_mount=/var/lib/postgresql/data
    lock -n || die "a backup is running (backups/.lock): run this once it has ended"
    upgrade_work=$(mktemp -d)
    # Compose files of the move's own: the older major's image on its mount, then the kit's with PGDATA <major>/new
    printf 'services:\n  postgres:\n    image: %s\n    volumes: !override\n      - postgres-data:%s\n' \
        "$old_image" "$old_mount" > "$upgrade_work/old.yml"
    printf 'services:\n  postgres:\n    environment:\n      PGDATA: /var/lib/postgresql/%s/new\n' "$pg_major" > "$upgrade_work/new.yml"
    echo "Moving PostgreSQL $pg_old's data to $pg_major (docs/postgres-major.md); the kit is stopped until it is done."
    kit_compose '' stop
    # The backup takes the added files from the server's container, which a docker compose down removed: made, not
    # started
    kit_compose '' up --no-start --no-deps wmanager || die "the server's container wasn't made (above)"
    trap upgrade_undo EXIT
    trap 'exit 130' INT TERM
    if [[ $pg_new == 1 ]]; then
        on_volume "rm -rf /v/$pg_major/new"
        echo "Removed $pg_major/new, left by a move cut short."
    fi
    kit_compose "$upgrade_work/old.yml" up -d --no-deps --wait --wait-timeout 300 postgres ||
        die "PostgreSQL $pg_old didn't start on its data (above)"
    local size others need avail
    size=$(pg_query postgres "SELECT pg_database_size('wmanager')")
    others=$(pg_query postgres "SELECT string_agg(datname, ', ' ORDER BY datname) FROM pg_database WHERE datname NOT IN ('postgres', 'wmanager', 'template0', 'template1')")
    # Room for the dump in backups/, and in Docker's filesystem for a second copy (the database and a fifth more, and
    # 256 MiB)
    need=$(( size / 1024 * 12 / 10 + 262144 ))
    avail=$(on_volume "df -Pk /v | awk 'NR == 2 { print \$4 }'")
    (( avail >= need )) ||
        die "the volume's filesystem has $((avail / 1024)) MiB free, the move needs about $((need / 1024)) MiB (a second copy of the database): free some, then run this again"
    avail=$(df -Pk backups | awk 'NR == 2 { print $4 }')
    (( avail >= size / 1024 )) ||
        die "backups/ has $((avail / 1024)) MiB free, the dump needs about $((size / 1048576)) MiB: free some, then run this again"
    pg_counts > "$upgrade_work/counts-old"
    backup_now "-pg$pg_old"
    kit_compose "$upgrade_work/old.yml" rm -sf postgres >/dev/null
    kit_compose "$upgrade_work/new.yml" up -d --no-deps --wait --wait-timeout 300 postgres ||
        die "PostgreSQL $pg_major didn't start in $pg_major/new (above)"
    # The roles from the secrets (init.sh made the first ones), before the dump's grants to them; nothing after them
    kit_compose "$upgrade_work/new.yml" run --rm --no-deps roles >/dev/null
    docker compose "${cf[@]}" exec -T postgres pg_restore --username postgres --role wmanager_owner --single-transaction \
        --exit-on-error --dbname wmanager < "$backup_file" || die "the dump didn't restore on PostgreSQL $pg_major (above)"
    # Before any migration: a pull can bring new ones, and they may change rows
    pg_counts > "$upgrade_work/counts-new"
    if ! cmp -s "$upgrade_work/counts-old" "$upgrade_work/counts-new"; then
        diff "$upgrade_work/counts-old" "$upgrade_work/counts-new" | head -20 >&2
        die "the tables' rows differ between PostgreSQL $pg_old and $pg_major (above)"
    fi
    local tables
    tables=$(wc -l < "$upgrade_work/counts-new")
    # CI's test of a move cut short at its worst moment (tests/ci/check-selfhosted.sh): no trap runs
    [[ ${WMANAGER_UPGRADE_DIE_AT:-} == before-rename ]] && kill -KILL $$
    kit_compose "$upgrade_work/new.yml" rm -sf postgres >/dev/null
    # One rename: over the empty folder a refused start of the kit's image leaves; a folder not empty refuses it. Ctrl-C
    # and TERM ignored from here: the rename, once begun, ends, and the EXIT trap says what happened only if it failed
    trap '' INT TERM
    on_volume "mkdir -p /v/$pg_major && mv -T /v/$pg_major/new /v/$pg_major/docker" ||
        die "$pg_major/new didn't become $pg_major/docker (above)"
    trap - EXIT INT TERM
    rm -rf "$upgrade_work"
    echo "PostgreSQL $pg_old's data is $pg_major's now: each of the $tables tables' rows the same in both."
    [[ -z $others ]] || echo "Warning: the databases $others weren't moved (only wmanager is); they stay with $pg_old's files." >&2
    docker compose "${cf[@]}" up -d || die "the data is moved, but the kit didn't start (above): docker compose up -d"
    echo "The kit runs on PostgreSQL $pg_major. $pg_old's files are kept in the volume: ./selfhosted.sh upgrade-postgres"
    echo "forget removes them once the server is checked; ./selfhosted.sh upgrade-postgres back goes back to them."
}
# A move that stops before its rename: whichever PostgreSQL it ran removed, <major>/new too; the older files as they
# were, the kit stopped
upgrade_undo() {
    local rc=$?
    trap - EXIT INT TERM
    docker compose "${cf[@]}" rm -sf postgres >/dev/null 2>&1 || true
    on_volume "rm -rf /v/$pg_major/new" >/dev/null 2>&1 || true
    rm -rf "$upgrade_work"
    echo "The move stopped before PostgreSQL $pg_major's data took the place of $pg_old's: $pg_old's files are as they" \
        "were, and the kit is stopped. Run ./selfhosted.sh upgrade-postgres again, or go back to the previous kit." >&2
    exit $(( rc == 0 ? 1 : rc ))
}

# Back to the older major's files (docs/postgres-major.md): a dump of the kit's major first (it restores on that major
# or later only), its folder renamed <major>/undone; then the previous kit, whose compose file names the older major
cmd_upgrade_back() {
    pg_setup
    pg_state
    [[ $pg_docker == 1 && $pg_old != none ]] ||
        die "nothing to go back to: that needs $pg_major's database moved here by upgrade-postgres and the older major's files still kept beside it"
    [[ $pg_undone == 0 ]] || die "$pg_major/undone is in the volume already: ./selfhosted.sh upgrade-postgres forget removes it"
    lock -n || die "a backup is running (backups/.lock): run this once it has ended"
    kit_compose '' stop
    kit_compose '' up --no-start --no-deps wmanager || die "the server's container wasn't made (above)"
    kit_compose '' up -d --no-deps --wait --wait-timeout 300 postgres || die "PostgreSQL $pg_major didn't start (above)"
    backup_now "-pg$pg_major"
    kit_compose '' rm -sf postgres >/dev/null
    on_volume "mv -T /v/$pg_major/docker /v/$pg_major/undone" || die "$pg_major/docker wasn't renamed (above)"
    local commit=''
    if git rev-parse --git-dir >/dev/null 2>&1; then
        commit=$(git log -1 --format=%H -S"image: postgres:$pg_old." -- docker-compose.yml 2>/dev/null || true)
        [[ -z $commit ]] || commit=$(git rev-parse --short "$commit^" 2>/dev/null || true)
    fi
    echo "Back at PostgreSQL $pg_old's files; $pg_major's database is kept as $pg_major/undone until ./selfhosted.sh upgrade-postgres forget."
    echo "What the server wrote on $pg_major is in $backup_file only, which restores on PostgreSQL $pg_major or later."
    echo "The audit heads in Loki newer than that are newer than $pg_old's audit log, as after a restore of an older dump."
    if [[ -n $commit ]]; then
        echo "The kit stays stopped: start the previous kit, the last whose compose file names $pg_old: git checkout $commit, then docker compose up -d --build."
    else
        echo "The kit stays stopped: start the previous kit (the release before, whose compose file names PostgreSQL $pg_old), then docker compose up -d --build."
    fi
}

# The files kept beside the kit's major removed: after a move, the older major's (and a back's <major>/undone); after
# a back, only <major>/undone (the older files are in use again)
cmd_upgrade_forget() {
    pg_setup
    pg_state
    if [[ $pg_docker == 1 ]]; then
        if [[ $pg_old == none && $pg_undone == 0 ]]; then echo "Nothing is kept beside PostgreSQL $pg_major's database."; return; fi
        if [[ $pg_old != none ]]; then
            if [[ $pg_where == top ]]; then
                on_volume "find /v -mindepth 1 -maxdepth 1 ! -name $pg_major -exec rm -rf {} +"
            else
                on_volume "rm -rf /v/${pg_where%/docker}"
            fi
            echo "Removed PostgreSQL $pg_old's files from the volume."
        fi
    elif [[ $pg_undone == 0 ]]; then
        echo "Nothing to remove: no $pg_major database moved here, no $pg_major/undone."
        return
    fi
    if [[ $pg_undone == 1 ]]; then
        on_volume "rm -rf /v/$pg_major/undone"
        echo "Removed $pg_major/undone, the database back left."
    fi
}

cmd_list() {
    [[ -s $tenants ]] || { echo "No companies yet: ./selfhosted.sh add-company <name> <id>"; return; }
    local name tenant
    while read -r name tenant; do
        printf '%-20s Loki tenant %s\n' "$name" "$tenant"
    done < "$tenants"
    long_names || true
}

[[ $# -ge 1 ]] || { sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 1; }
cmd=$1; shift
case $cmd in
    init)        [[ $# -eq 0 ]] || die "usage: $0 init"; cmd_init ;;
    add-company) [[ $# -eq 2 ]] || die "usage: $0 add-company <name> <id on wmanager-server>"; cmd_add_company "$@" ;;
    list)        cmd_list ;;
    create-owner) [[ $# -eq 1 ]] || die "usage: $0 create-owner <e-mail>"; cmd_create_owner "$1" ;;
    backup)      [[ $# -eq 0 ]] || die "usage: $0 backup"; cmd_backup ;;
    restore)     [[ $# -eq 1 ]] || die "usage: $0 restore <file>"; cmd_restore "$1" ;;
    agent)       [[ $# -le 1 ]] || die "usage: $0 agent [vX.Y.Z]"; cmd_agent "$@" ;;
    upgrade-postgres)
        [[ $# -le 1 ]] || die "usage: $0 upgrade-postgres [back|forget]"
        case ${1:-} in
            '')     cmd_upgrade_postgres ;;
            back)   cmd_upgrade_back ;;
            forget) cmd_upgrade_forget ;;
            *)      die "usage: $0 upgrade-postgres [back|forget]" ;;
        esac ;;
    *)           die "unknown command $cmd (init, add-company, list, create-owner, backup, restore, agent, upgrade-postgres)" ;;
esac

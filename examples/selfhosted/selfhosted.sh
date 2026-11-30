#!/usr/bin/env bash
# wmanager: Grafana and Loki of your own, on a server with Docker (docs/monitoring.md: Hosting Grafana and Loki yourself),
# and wmanager-server with its PostgreSQL (docs/server.md). Run it in this folder, with ../grafana next to it (as in the
# repository).
#
#   ./selfhosted.sh init                   the server's names, the e-mail for the certificates; writes .env (with a
#                                          Grafana admin password) and secrets/ (the database's passwords), copies
#                                          the dashboard
#   ./selfhosted.sh add-company <name>     a Loki tenant for the company (the next number from 1001), its logins
#                                          (a write token for the computers, a read token for tools/wm.ps1 status;
#                                          only their hashes are kept), a Grafana data source and its alert rules,
#                                          and a place for its management source (as "source")
#   ./selfhosted.sh add-company <name> <id>
#                                          a company of wmanager-server: its Loki tenant is its id there (the panel's
#                                          company page, "Logs"), where the server passes its computers' logs; a
#                                          Grafana data source and its alert rules, no logins and no source (the
#                                          computers hold none)
#   ./selfhosted.sh source <name>          the place for the company's management source, for a company added
#                                          without one: sources/<name>, served at https://<logs name>/source/<name>/
#                                          to the computers with a login of its own (Management.AuthHeader)
#   ./selfhosted.sh address <name>         where the computers read the company's source, and its folder here (for
#                                          tools/wm.ps1 <company> target, over ssh)
#   ./selfhosted.sh list                   the companies, their tenants and source addresses
#   ./selfhosted.sh create-owner <e-mail>  the owner of wmanager-server, once it runs; asks for the password (or reads
#                                          one line from a pipe)
#   ./selfhosted.sh backup                 a dump of wmanager-server's database, and a tar of the files added with
#                                          wmanager-sign add-file, into backups/ (only you can read them)
#   ./selfhosted.sh restore <file>         put a dump back: stops wmanager-server, replaces its database, starts it
#   ./selfhosted.sh agent [vX.Y.Z]         the signed wmanager-agent.exe of this kit's release (../../VERSION) or the
#                                          one given, from the release, checked against its SHA256SUMS (and again
#                                          each time): what the server tags for a company's installer (init does
#                                          it too, and goes on without it when it can't)
#
# A company's name is the one tools/wm.ps1 uses (letters, digits, . _ -); addresses and file names use it in lower
# case with . and _ as -.
# Then docker compose up -d (after add-company: docker compose restart caddy grafana). init takes its answers from
# LOKI_DOMAIN, GRAFANA_DOMAIN, PANEL_DOMAIN and ACME_EMAIL when they are set. Needs docker, openssl and python3, and
# curl for the agent.
set -euo pipefail

die() { echo "ERROR: $*" >&2; exit 1; }

# Grafana and Loki run as users of their own in the containers: what this writes must be readable to them (.env not)
umask 022
here=$(cd "$(dirname "$0")" && pwd)
cd "$here"
caddy_image=caddy:2.8.4
tenants=caddy/tenants

# The company's name in addresses, file names and Grafana identifiers
slug() { printf '%s' "$1" | tr 'A-Z._' 'a-z--'; }
# The name as tools/wm.ps1 takes it
valid_name() { [[ $1 =~ ^[A-Za-z0-9][A-Za-z0-9._-]{1,39}$ && $1 =~ [A-Za-z] && $1 != *. ]]; }
known() { [[ -f $tenants ]] && awk -v n="$1" '$1 == n { found = 1 } END { exit !found }' "$tenants"; }
# A company of wmanager-server: its tenant is its id there (a v0 company's is a number)
of_server() { awk -v n="$1" '$1 == n && $2 ~ /-/ { found = 1 } END { exit !found }' "$tenants"; }
domain() { sed -n 's/^LOKI_DOMAIN=//p' .env; }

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
    mkdir -p caddy/sources sources grafana/provisioning/datasources grafana/provisioning/alerting grafana/dashboards
    touch caddy/push-users caddy/read-users "$tenants"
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
    chmod -R a+rX loki.yaml Caddyfile grafana postgres   # a checkout made with umask 077 too (nothing secret in them)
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
        return
    fi
    local loki=${LOKI_DOMAIN:-} grafana=${GRAFANA_DOMAIN:-} panel=${PANEL_DOMAIN:-} email=${ACME_EMAIL:-}
    [[ -n $loki ]] || read -rp "Name of the server the computers send logs to (e.g. logs.example.com): " loki
    [[ -n $grafana ]] || read -rp "Name for Grafana (e.g. grafana.example.com): " grafana
    [[ -n $panel ]] || read -rp "Name for wmanager-server's panel (e.g. wm.example.com): " panel
    [[ -n $email ]] || read -rp "E-mail for the certificates (Let's Encrypt): " email
    [[ $loki =~ ^[A-Za-z0-9.-]+$ && $grafana =~ ^[A-Za-z0-9.-]+$ && $panel =~ ^[A-Za-z0-9.-]+$ ]] ||
        die "a server name: letters, digits, dots and dashes"
    [[ $email == *@* ]] || die "an e-mail address, please"
    (umask 077; {
        echo "# wmanager: Grafana and Loki of your own, and wmanager-server (selfhosted.sh init). All three names must"
        echo "# point to this server."
        echo "LOKI_DOMAIN=$loki"
        echo "GRAFANA_DOMAIN=$grafana"
        echo "PANEL_DOMAIN=$panel"
        echo "ACME_EMAIL=$email"
        echo "GRAFANA_ADMIN_PASSWORD=$(openssl rand -hex 16)"
        echo "# E-mail for the alerts (Grafana: Alerting > Contact points), e.g. SMTP_HOST=smtp.example.com:587"
        echo "SMTP_ENABLED=false"
        echo "SMTP_HOST="
        echo "SMTP_USER="
        echo "SMTP_PASSWORD="
        echo "SMTP_FROM="
    } > .env)
    echo "Written .env (readable by you only). Grafana: https://$grafana, user admin, the password in .env."
    echo "Next: ./selfhosted.sh add-company <name>, then docker compose up -d, then ./selfhosted.sh create-owner <e-mail>"
    echo "(the panel: https://$panel)"
}

# A password hash for Caddy's basic_auth; the token goes in on stdin, not on a command line
hash_token() {
    printf '%s\n' "$1" | docker run -i --rm "$caddy_image" caddy hash-password | tail -n1
}

cmd_add_company() {
    local name=$1 server_id=${2:-}
    valid_name "$name" || die "a company name: 2 to 40 letters, digits, . _ -, with a letter, as tools/wm.ps1 takes it ('$name')"
    [[ -f .env && -f $tenants ]] || die "run ./selfhosted.sh init first"
    local id
    id=$(slug "$name")
    awk -v s="$id" '{ n = tolower($1); gsub(/[._]/, "-", n) } n == s { found = 1 } END { exit !found }' "$tenants" &&
        die "there is a company $name already (or one whose name differs only in case, . or _)"
    if [[ -n $server_id ]]; then
        # A company of wmanager-server: the server passes its computers' logs to the tenant of its id
        server_id=$(printf '%s' "$server_id" | tr 'A-F' 'a-f')
        [[ $server_id =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]] ||
            die "the company's id on wmanager-server, as its page in the panel gives it (Logs): 8-4-4-4-12 hex digits ('$2')"
        awk -v t="$server_id" '$2 == t { found = 1 } END { exit !found }' "$tenants" &&
            die "the tenant $server_id is another company's already (./selfhosted.sh list)"
        echo "$name $server_id" >> "$tenants"
        grafana_company "$name" "$id" "$server_id"
        echo "Company $name of wmanager-server: Loki tenant $server_id, where the server passes its computers' logs"
        echo "(WMANAGER_LOKI_URL, set by this kit). No logins nor source: the computers hold none."
        echo "Then: docker compose restart grafana"
        return
    fi
    local tenant
    tenant=$(awk 'BEGIN { max = 1000 } $2 ~ /^[0-9]+$/ && $2 > max { max = $2 } END { print max + 1 }' "$tenants")
    local write reader
    write=$(openssl rand -hex 24)
    reader=$(openssl rand -hex 24)
    echo "$tenant $(hash_token "$write")" >> caddy/push-users
    echo "$tenant $(hash_token "$reader")" >> caddy/read-users
    echo "$name $tenant" >> "$tenants"
    grafana_company "$name" "$id" "$tenant"
    echo "Company $name: Loki tenant $tenant."
    echo "Its configuration (pwsh tools/wm.ps1 $name config, the Loki questions):"
    echo "  LokiUrl   https://$(domain)"
    echo "  LokiUser  $tenant"
    echo "  LokiToken $write"
    echo "Read-only, for pwsh tools/wm.ps1 $name monitoring (the Grafana Cloud token question): $reader"
    cmd_source "$name" quiet
    echo "The tokens are shown only now (the server keeps their hashes). Then: docker compose restart caddy grafana"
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

# The company's management source: a folder the helper fills (rsync over ssh), served by Caddy to the computers with
# a login of the company's own (Basic, the hash kept), GET only. Not replaced: the computers have its header.
cmd_source() {
    local name=$1 quiet=${2:-}
    known "$name" || die "no company $name here (./selfhosted.sh list)"
    of_server "$name" && die "$name is a company of wmanager-server: its computers get what they run from the server, not a source"
    local id snippet
    id=$(slug "$name")
    snippet=caddy/sources/$id.caddy
    [[ -e $snippet ]] && die "$name has its source login already; the computers use its header. To replace it (they then need the new one): rm $snippet, then ./selfhosted.sh source $name"
    mkdir -p caddy/sources "sources/$id"
    local token hash
    token=$(openssl rand -hex 24)
    hash=$(hash_token "$token")
    cat > "$snippet" <<SNIPPET
# The management source of $name (selfhosted.sh source), GET only, with its login (Management.AuthHeader)
@source-$id {
	method GET HEAD
	path /source/$id/*
}
handle @source-$id {
	basic_auth {
		$id $hash
	}
	uri strip_prefix /source/$id
	root * /srv/sources/$id
	file_server
}
SNIPPET
    [[ -n $quiet ]] || echo "Company $name: its management source goes to sources/$id."
    echo "Where its computers read the source (pwsh tools/wm.ps1 $name target, then s):"
    echo "  Source     https://$(domain)/source/$id"
    echo "  AuthHeader Basic $(printf '%s:%s' "$id" "$token" | base64 -w0)"
    [[ -n $quiet ]] || echo "The header is shown only now (the server keeps its hash). Then: docker compose restart caddy"
}

# For tools/wm.ps1 target: one line each, "source <address>" and "folder <path in this folder>"
cmd_address() {
    local name=$1
    known "$name" || die "no company $name here (./selfhosted.sh list)"
    of_server "$name" && die "$name is a company of wmanager-server: it has no source here"
    local id
    id=$(slug "$name")
    [[ -e caddy/sources/$id.caddy ]] || die "$name has no place for its source yet: ./selfhosted.sh source $name"
    echo "source https://$(domain)/source/$id"
    echo "folder sources/$id"
}

# wmanager-server's owner. The password is typed at the terminal (or one line comes from a pipe); it never goes on a
# command line.
cmd_create_owner() {
    local email=$1 tty=()
    [[ -t 0 ]] || tty=(-T)
    docker compose exec "${tty[@]}" wmanager /usr/local/bin/wmanager-server create-owner "$email"
}

# A dump of wmanager-server's database (custom format, with its roles' ownership), readable by you only
cmd_backup() {
    (umask 077; mkdir -p backups)
    local file
    file=backups/wmanager-$(date -u +%Y%m%dT%H%M%SZ).dump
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
}

sql() { docker compose exec -T postgres psql -v ON_ERROR_STOP=1 --username postgres --dbname postgres -q "$@"; }

# Into a database of its own first, as the owner of the tables and in one transaction: a dump that doesn't restore
# leaves the database in use as it was. Then the two change places; the one before stays as wmanager_old.
cmd_restore() {
    local file=$1
    [[ -s $file ]] || die "no dump $file"
    sql -c "DROP DATABASE IF EXISTS wmanager_new WITH (FORCE)" -c "CREATE DATABASE wmanager_new OWNER wmanager_owner" \
        -c "REVOKE ALL ON DATABASE wmanager_new FROM PUBLIC" -c "GRANT CONNECT ON DATABASE wmanager_new TO wmanager" \
        -c "GRANT CONNECT ON DATABASE wmanager_new TO wmanager_grafana"
    if ! docker compose exec -T postgres pg_restore --username postgres --role wmanager_owner --single-transaction \
            --exit-on-error --dbname wmanager_new < "$file"; then
        sql -c "DROP DATABASE IF EXISTS wmanager_new WITH (FORCE)"
        die "$file didn't restore; the database in use is as it was"
    fi
    # Grafana too: it reads the computers' last contact, and a database in use can't be renamed
    docker compose stop wmanager grafana
    sql -c "DROP DATABASE IF EXISTS wmanager_old WITH (FORCE)" -c "ALTER DATABASE wmanager RENAME TO wmanager_old" \
        -c "ALTER DATABASE wmanager_new RENAME TO wmanager"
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
    echo "Restored $file; wmanager-server and Grafana started again. The database before it is kept as wmanager_old until the next restore."
    echo "The audit heads in Loki newer than the dump no longer match: an older dump ends before them."
}

cmd_list() {
    [[ -s $tenants ]] || { echo "No companies yet: ./selfhosted.sh add-company <name>"; return; }
    local name tenant id where
    while read -r name tenant; do
        id=$(slug "$name")
        where="no source here (./selfhosted.sh source $name)"
        [[ -e caddy/sources/$id.caddy ]] && where="source https://$(domain)/source/$id"
        of_server "$name" && where="of wmanager-server, its logs through the server"
        printf '%-20s Loki tenant %s, %s\n' "$name" "$tenant" "$where"
    done < "$tenants"
}

[[ $# -ge 1 ]] || { sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 1; }
cmd=$1; shift
case $cmd in
    init)        [[ $# -eq 0 ]] || die "usage: $0 init"; cmd_init ;;
    add-company) [[ $# -ge 1 && $# -le 2 ]] || die "usage: $0 add-company <name> [<id on wmanager-server>]"; cmd_add_company "$@" ;;
    source)      [[ $# -eq 1 ]] || die "usage: $0 source <name>"; [[ -f .env ]] || die "run ./selfhosted.sh init first"; cmd_source "$1" ;;
    address)     [[ $# -eq 1 ]] || die "usage: $0 address <name>"; [[ -f .env ]] || die "run ./selfhosted.sh init first"; cmd_address "$1" ;;
    list)        cmd_list ;;
    create-owner) [[ $# -eq 1 ]] || die "usage: $0 create-owner <e-mail>"; cmd_create_owner "$1" ;;
    backup)      [[ $# -eq 0 ]] || die "usage: $0 backup"; cmd_backup ;;
    restore)     [[ $# -eq 1 ]] || die "usage: $0 restore <file>"; cmd_restore "$1" ;;
    agent)       [[ $# -le 1 ]] || die "usage: $0 agent [vX.Y.Z]"; cmd_agent "$@" ;;
    *)           die "unknown command $cmd (init, add-company, source, address, list, create-owner, backup, restore, agent)" ;;
esac

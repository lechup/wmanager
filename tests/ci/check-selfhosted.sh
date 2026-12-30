#!/usr/bin/env bash
# CI: checks examples/selfhosted end to end with Docker: init, two companies of wmanager-server, docker compose up
# (certificates of Caddy's own instead of Let's Encrypt), then the tenants as the server fills them (each company's
# lines in the tenant of its id) and Grafana: the data source of each company reads its tenant only, the dashboards and
# the alert rules are provisioned. And wmanager-server: built from this repository, behind Caddy, with its PostgreSQL
# roles; the owner made with selfhosted.sh, a sign-in, its headers, the audit heads in Loki, a backup and a restore.
# Then a kit on PostgreSQL 17, as it ran before, moved to 19 by upgrade-postgres, cut short, back and forgotten.
#
# Usage: tests/ci/check-selfhosted.sh            (needs docker with compose, curl, openssl and python3)
set -Eeuo pipefail
# A command that ends the script (set -e) says so, with its line: the checks' own failures go through fail() and go
# on; a command's failure in a command substitution or a subshell ($BASH_SUBSHELL), which doesn't end it, says nothing
trap 'rc=$?; ((BASH_SUBSHELL)) || echo "FAIL  stopped at tests/ci/check-selfhosted.sh line $LINENO${FUNCNAME[0]:+ (in ${FUNCNAME[0]})}: $BASH_COMMAND (exit $rc)" >&2' ERR

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
project=wmself$$
export COMPOSE_PROJECT_NAME=$project   # selfhosted.sh's own docker compose commands reach the same project
export WMANAGER_IMAGE=wmanager-server:ci-$project   # built for this run, removed after it
cleanup() {
    (cd "$work/examples/selfhosted" 2>/dev/null && docker compose -p "$project" down -v >/dev/null 2>&1) || true
    docker image rm "$WMANAGER_IMAGE" >/dev/null 2>&1 || true
    rm -rf "$work"
}
trap cleanup EXIT
fail() { echo "FAIL  $*"; failures=$((failures + 1)); }
ok() { echo "ok    $*"; }
failures=0

mkdir -p "$work/examples"
cp -r "$root/examples/selfhosted" "$root/examples/grafana" "$work/examples/"
# What server/Dockerfile builds from (the compose file's build context is the repository's top)
cp -r "$root/go.mod" "$root/go.sum" "$root/verify" "$root/internal" "$root/library" "$root/server" "$root/.dockerignore" "$work/"
cd "$work/examples/selfhosted"
free_port() { python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()'; }
http_port=$(free_port)
https_port=$(free_port)
export CADDY_HTTP_PORT=$http_port CADDY_HTTPS_PORT=$https_port CADDY_GLOBAL=local_certs
export PANEL_PORT_SUFFIX=":$https_port" WMANAGER_LOKI_HEAD_EVERY=3s
GRAFANA_DOMAIN=grafana.localhost PANEL_DOMAIN=panel.localhost ACME_EMAIL=ci@example.test \
    ./selfhosted.sh init
[[ $(stat -c %a secrets) == 700 ]] || { echo "ERROR: secrets/ can be opened by others" >&2; exit 1; }
for f in postgres-password owner-password server-password database-url migrate-database-url grafana-db-password; do
    [[ -s secrets/$f && $(stat -c %a "secrets/$f") == 444 ]] || { echo "ERROR: secrets/$f missing or not 444" >&2; exit 1; }
    grep -qF "$(cat "secrets/$f")" .env && { echo "ERROR: secrets/$f is in .env" >&2; exit 1; }
done
grep -q '^LOKI_DOMAIN=' .env && { echo "ERROR: init asked for a name for Loki, which isn't served" >&2; exit 1; }
# Companies of wmanager-server: the tenant is the id there, as the panel gives it (in capitals: kept in lower case)
acme_id=0c000000-0000-4000-8000-0000000000aa
globex_id=0c000000-0000-4000-8000-0000000000bb
./selfhosted.sh add-company acme "${acme_id^^}" > acme.txt
./selfhosted.sh add-company globex "$globex_id" > globex.txt
./selfhosted.sh list | tee list.txt
grep -qx "acme $acme_id" companies && grep -q "^acme .*Loki tenant $acme_id" list.txt ||
    { cat acme.txt companies list.txt; echo "ERROR: add-company didn't keep the tenant of the id" >&2; exit 1; }
# A name of 36 characters would make a data source uid of 41, which Grafana refuses
! ./selfhosted.sh add-company other 2>/dev/null && ! ./selfhosted.sh add-company other "$acme_id" 2>/dev/null &&
    ! ./selfhosted.sh add-company other 0c000000-0000-4000-8000 2>/dev/null && ! ./selfhosted.sh add-company ACME "$globex_id" 2>/dev/null &&
    ! ./selfhosted.sh add-company "a$(printf '%035d' 0)" 0c000000-0000-4000-8000-0000000000cc 2>/dev/null ||
    { echo "ERROR: a company without an id, a tenant taken twice, a bad id, a name taken twice or too long was taken" >&2; exit 1; }
# An older kit's list, in caddy/, is taken over
mkdir -p caddy && mv companies caddy/tenants && ./selfhosted.sh list > /dev/null
[[ -f companies && ! -e caddy/tenants ]] || { echo "ERROR: the list in caddy/ wasn't taken over" >&2; exit 1; }
# An older kit's company with a name of 36 to 40 characters (it took them), which Grafana now refuses: init stops
# before changing anything, naming it and how to rename it; list names it too
long_name="a$(printf '%039d' 0)"
cp companies companies.before && cp .env env.before
echo "$long_name 0c000000-0000-4000-8000-0000000000dd" >> companies
if ./selfhosted.sh init > long.txt 2>&1; then
    cat long.txt; echo "ERROR: init went on with a company name Grafana refuses" >&2; exit 1
fi
listed=$(./selfhosted.sh list 2>&1)
grep -q "company $long_name (40 characters, 35 at most)" long.txt &&
    grep -q "add-company <a name of 35 characters at most> 0c000000-0000-4000-8000-0000000000dd" long.txt &&
    cmp -s .env env.before && [[ $listed == *"company $long_name (40 characters"* ]] ||
    { cat long.txt; echo "$listed"; echo "ERROR: init or list didn't name the company whose name is too long, or init changed .env" >&2; exit 1; }
mv companies.before companies && rm env.before long.txt

docker compose -p "$project" up -d --build
grafana() { curl -sk --resolve "grafana.localhost:$https_port:127.0.0.1" "$@"; }
inside() { docker compose -p "$project" exec -T grafana wget -qO- "$@"; }   # from Grafana's container, as the server
for _ in $(seq 1 120); do [[ $(inside http://loki:3100/ready 2>/dev/null) == ready ]] && break; sleep 1; done
for _ in $(seq 1 120); do grafana -f "https://grafana.localhost:$https_port/api/health" >/dev/null 2>&1 && break; sleep 1; done
# Each container's output kept by Docker within a limit (json-file, 20 MB, 5 files), the ones that ended too
logcfg=$(for c in $(docker compose -p "$project" ps -aq); do
    docker inspect -f '{{.Name}} {{.HostConfig.LogConfig.Type}} {{index .HostConfig.LogConfig.Config "max-size"}} {{index .HostConfig.LogConfig.Config "max-file"}}' "$c"
done)
[[ $(grep -c ' json-file 20m 5$' <<< "$logcfg") == "$(docker compose -p "$project" config --services | wc -l)" ]] &&
    ok "every container's output kept within a limit" || fail "the containers' logs: $logcfg"

push() {   # <tenant> <host label>: one line, as wmanager-server passes a computer's to the tenant of its company's id
    local ns
    ns=$(python3 -c 'import time; print(int(time.time() * 1e9))')
    inside --header "X-Scope-OrgID: $1" --header 'Content-Type: application/json' \
        --post-data "{\"streams\":[{\"stream\":{\"service_name\":\"wmanager\",\"host\":\"$2\",\"job\":\"update\",\"level\":\"info\"},\"values\":[[\"$ns\",\"End: warnings 0, errors 0.\"]]}]}" \
        http://loki:3100/loki/api/v1/push >/dev/null
}
push "$acme_id" office-acme && push "$globex_id" office-globex && ok "the server's way: a line in the tenant of each company's id" ||
    fail 'lines in the tenants'
sleep 2

# --- Grafana ---------------------------------------------------------------------------------------------------
password=$(sed -n 's/^GRAFANA_ADMIN_PASSWORD=//p' .env)
g() { grafana -u "admin:$password" -H 'Content-Type: application/json' "$@"; }
ds=$(g "https://grafana.localhost:$https_port/api/datasources")
echo "$ds" | grep -q '"uid":"loki-acme"' && echo "$ds" | grep -q '"uid":"loki-globex"' &&
    ok 'a data source per company' || fail "data sources: $ds"
count_in() {   # <data source uid> <host>: how many lines of that host it reads in the last hour
    g -X POST "https://grafana.localhost:$https_port/api/ds/query" --data \
        "{\"from\":\"now-1h\",\"to\":\"now\",\"queries\":[{\"refId\":\"A\",\"datasource\":{\"uid\":\"$1\"},\"expr\":\"sum(count_over_time({service_name=\\\"wmanager\\\", host=\\\"$2\\\"}[1h]))\",\"queryType\":\"instant\"}]}" |
        python3 -c '
import json, sys
d = json.load(sys.stdin)
values = [v for f in d["results"]["A"].get("frames", []) for v in (f["data"]["values"][-1] if f["data"]["values"] else [])]
print(int(sum(values)) if values else 0)'
}
[[ $(count_in loki-acme office-acme) -ge 1 ]] && ok "Grafana reads acme's lines through acme's data source" || fail "acme's data source reads $(count_in loki-acme office-acme)"
[[ $(count_in loki-globex office-globex) -ge 1 ]] && ok "and globex's through globex's" || fail "globex's data source reads $(count_in loki-globex office-globex)"
[[ $(count_in loki-acme office-globex) == 0 && $(count_in loki-globex office-acme) == 0 ]] &&
    ok "acme's lines and globex's stay apart" || fail "acme and globex see each other"
[[ $(g -o /dev/null -w '%{http_code}' "https://grafana.localhost:$https_port/api/dashboards/uid/wmanager") == 200 ]] && ok 'the dashboard is there' || fail 'no dashboard'
rules=$(g "https://grafana.localhost:$https_port/api/v1/provisioning/alert-rules")
n=$(echo "$rules" | python3 -c 'import json, sys; print(len(json.load(sys.stdin)))')
want=$(( 2 * $(grep -c -- '- alert:' ../grafana/wmanager-alerts.yaml) + 1 ))   # and wmanager-server's computers
[[ $n == "$want" ]] && ok "the alert rules of the two companies, and of the computers ($n)" || fail "alert rules: $n, not $want"
echo "$rules" | grep -q '"uid":"wmanager-computers-silent"' && ok "the rule of the computers' last contact" || fail 'no rule of the computers'
# wmanager-server's database through Grafana's own role: the computers' last contact, and nothing else
sql() {   # <SQL>: the answer of Grafana's data source of wmanager-server's database
    g -X POST "https://grafana.localhost:$https_port/api/ds/query" --data \
        "{\"from\":\"now-1h\",\"to\":\"now\",\"queries\":[{\"refId\":\"A\",\"datasource\":{\"uid\":\"pg-wmanager-server\"},\"format\":\"table\",\"rawQuery\":true,\"rawSql\":\"$1\"}]}"
}
sql_value() {   # <SQL>: the first value of its answer, or "error: ..." (also for no answer at all)
    sql "$1" | python3 -c '
import json, sys
try:
    a = json.load(sys.stdin)["results"]["A"]
    print("error: " + a["error"] if a.get("error") else a["frames"][0]["data"]["values"][0][0])
except Exception as e:
    print("error: no answer (%s)" % e)'
}
[[ $(g "https://grafana.localhost:$https_port/api/datasources/uid/pg-wmanager-server/health") == *'"status":"OK"'* ]] &&
    ok "Grafana reaches wmanager-server's database with its own role" || fail "the database's data source: $(g "https://grafana.localhost:$https_port/api/datasources/uid/pg-wmanager-server/health")"
# No computer has enrolled here: 0 of them, through the join of the dashboard and the rule
[[ $(sql_value 'SELECT count(*) AS n FROM computers c JOIN companies co ON co.id = c.company_id WHERE coalesce(c.last_contact, c.enrolled_at) < now()') == 0 ]] &&
    ok "Grafana reads the computers' last contact" || fail "the computers' query: $(sql_value 'SELECT count(*) FROM computers')"
[[ $(sql_value 'SELECT public_key FROM computers') == *'permission denied'* && $(sql_value 'SELECT email FROM accounts') == *'permission denied'* &&
   $(sql_value 'SELECT last_address FROM computers') == *'permission denied'* && $(sql_value 'SELECT count(*) FROM secrets') == *'permission denied'* ]] &&
    ok "Grafana's role reads no key, address, account or secret" || fail "Grafana's role reads too much: $(sql_value 'SELECT email FROM accounts')"
# Its role's limits: only the server's database, and temporary files it can't raise
[[ $(docker compose -p "$project" exec -T postgres psql -tA -U postgres -d wmanager -c \
        "SELECT has_database_privilege('wmanager_grafana', 'postgres', 'CONNECT'), has_database_privilege('wmanager_grafana', 'template1', 'CONNECT')") == 'f|f' &&
   $(sql_value "SET temp_file_limit = '100GB'") == *'permission denied'* ]] &&
    ok "Grafana's role opens no other database and keeps its limit on temporary files" || fail "Grafana's role's limits: $(sql_value "SET temp_file_limit = '100GB'")"
[[ $(g -o /dev/null -w '%{http_code}' "https://grafana.localhost:$https_port/api/dashboards/uid/wmanager-server") == 200 ]] &&
    ok "the computers' dashboard is there" || fail "no computers' dashboard"
# The rule fires for a company with a computer silent for 4 days, not for one heard of now (a company and computers
# put in by hand for this, and taken out after)
docker compose -p "$project" exec -T postgres psql -q -v ON_ERROR_STOP=1 -U postgres -d wmanager -c "
    INSERT INTO companies (id, name) VALUES ('0c000000-0000-4000-8000-000000000001', 'CI silent');
    INSERT INTO computers (id, company_id, public_key, name, last_contact) VALUES
        (repeat('a', 64), '0c000000-0000-4000-8000-000000000001', '\\x00', 'OFF-01', now() - interval '4 days'),
        (repeat('b', 64), '0c000000-0000-4000-8000-000000000001', '\\x00', 'ON-01', now())" >/dev/null
evaluated=$(python3 - ../grafana/wmanager-server-alerts.yaml <<'PY' | g -X POST "https://grafana.localhost:$https_port/api/v1/eval" --data @-
import json, re, sys
text = open(sys.argv[1]).read()
sql = re.search(r'rawSql: >-\n((?:\s{16}.*\n)+)', text).group(1).split()
sql = ' '.join(sql)
print(json.dumps({"condition": "B", "data": [
    {"refId": "A", "relativeTimeRange": {"from": 900, "to": 0}, "datasourceUid": "pg-wmanager-server",
     "model": {"refId": "A", "format": "table", "rawQuery": True, "editorMode": "code", "rawSql": sql}},
    {"refId": "B", "datasourceUid": "__expr__", "model": {"refId": "B", "type": "threshold", "expression": "A",
     "conditions": [{"evaluator": {"type": "gt", "params": [0]}}]}}]}))
PY
)
docker compose -p "$project" exec -T postgres psql -q -U postgres -d wmanager -c \
    "DELETE FROM companies WHERE id = '0c000000-0000-4000-8000-000000000001'" >/dev/null
echo "$evaluated" | python3 -c '
import json, sys
r = json.load(sys.stdin)
def values(ref):   # {company: value} of a query or expression
    return {f["schema"]["fields"][0].get("labels", {}).get("company"): f["data"]["values"][0][0]
            for f in r["results"][ref].get("frames", []) if f["data"]["values"]}
sys.exit(0 if values("A").get("CI silent") == 1 and values("B").get("CI silent") == 1 else 1)' && ok "the rule fires for a company's computer silent for 4 days" || fail "the rule of the computers: $evaluated"
echo "$rules" | grep -q '"title":"acme: WmanagerSilent"' && ok 'the rules are named by company' || fail 'rule titles'

# --- wmanager-server behind Caddy -------------------------------------------------------------------------------
panel() { curl -sk --resolve "panel.localhost:$https_port:127.0.0.1" "$@"; }
purl="https://panel.localhost:$https_port"
for _ in $(seq 1 120); do [[ $(panel -o /dev/null -w '%{http_code}' "$purl/healthz") == 200 ]] && break; sleep 1; done
[[ $(panel -o /dev/null -w '%{http_code}' "$purl/healthz") == 200 ]] && ok 'the panel answers through Caddy' || fail 'no panel'
owner_pw=$(openssl rand -hex 12)
if printf '%s\n' "$owner_pw" | ./selfhosted.sh create-owner owner@example.test | grep -q 'owner owner@example.test made'; then
    ok 'create-owner makes the owner, the password from a pipe'
else
    fail 'create-owner'
fi
signin() {   # prints the status and the redirect of a sign-in with the owner's password
    panel -o /dev/null -w '%{http_code} %{redirect_url}' --data-urlencode email=owner@example.test \
        --data-urlencode "password=$1" "$purl/signin"
}
[[ $(signin "$owner_pw") == "303 $purl/signin/totp" ]] && ok 'the owner signs in, then sets up the second factor' || fail "sign-in: $(signin "$owner_pw")"
[[ $(signin wrong-password-here) == '401 ' ]] && ok 'a wrong password is refused' || fail 'a wrong password'
hdrs=$(panel -D - -o /dev/null "$purl/signin")
echo "$hdrs" | grep -qi "^content-security-policy: default-src 'none'" && echo "$hdrs" | grep -qi '^strict-transport-security:' &&
    ok "the panel's headers (CSP, HSTS)" || fail "headers: $hdrs"
[[ $(panel -o /dev/null -w '%{http_code}' -H 'Sec-Fetch-Site: cross-site' --data email=x "$purl/signin") == 403 ]] &&
    ok 'a form from another site is refused' || fail 'a cross-site form'
panel -o /dev/null -H 'X-Forwarded-For: 203.0.113.77' --data email=nobody@example.test --data password=x "$purl/signin"
sleep 1
[[ $(docker compose -p "$project" logs wmanager 2>&1 || true) == *203.0.113.77* ]] &&
    fail "a browser's own X-Forwarded-For was believed" || ok "a browser's own X-Forwarded-For is not believed"
server_secrets=$(docker inspect "$(docker compose -p "$project" ps -q wmanager)" --format '{{range .Mounts}}{{.Destination}} {{end}}')
[[ $server_secrets == *database-url* && $server_secrets != *migrate-database-url* ]] &&
    ok "the server's container doesn't get the owner's password" || fail "the server's mounts: $server_secrets"
# A deletion's range as the server asks (Loki refuses a start before 2001 as no time at all: 400, not the refusal)
since=$(( $(date +%s) - 172800 )) until=$(( $(date +%s) - 86400 ))
heads_delete=$(docker compose -p "$project" exec -T grafana wget -qO- --header 'X-Scope-OrgID: wmanager-server' --post-data '' \
    "http://loki:3100/loki/api/v1/delete?query=%7Bjob%3D%22audit-head%22%7D&start=$since&end=$until" 2>&1; echo "rc=$?")
[[ $heads_delete == *403* && $heads_delete != *rc=0 ]] &&
    ok "Loki takes no deletion of the audit heads (403)" || fail "the audit heads' deletion: $heads_delete"
# The server's request to delete a company's lines past its period (v1.3, requirement 26a): taken in its tenant
company_delete=$(docker compose -p "$project" exec -T grafana wget -qO- --header "X-Scope-OrgID: $acme_id" --post-data '' \
    "http://loki:3100/loki/api/v1/delete?query=%7Bcomputer%3D~%22.%2B%22%7D&start=$since&end=$until" 2>&1; echo "rc=$?")
[[ $company_delete == *rc=0 ]] &&
    ok "Loki takes the server's deletion of a company's lines" || fail "a company's deletion: $company_delete"
heads=''
for _ in $(seq 1 30); do
    heads=$(docker compose -p "$project" exec -T grafana wget -qO- --header 'X-Scope-OrgID: wmanager-server' \
        'http://loki:3100/loki/api/v1/query_range?query=%7Bjob%3D%22audit-head%22%7D&limit=10' 2>/dev/null || true)
    [[ $heads == *'\"chain\":\"server\"'* ]] && break
    sleep 2
done
[[ $heads == *'\"chain\":\"server\"'* ]] && ok "the audit log's head reaches Loki" || fail "no audit head in Loki: $heads"
# A file in the volume of the files added with add-file, as the server keeps one, to see it backed up and put back
server_id=$(docker compose -p "$project" ps -q wmanager)
mkdir -p filetest/c1 && echo 'a driver' > filetest/c1/f1
tar -C filetest -cf filetest.tar . && docker cp -a - "$server_id":/var/lib/wmanager/files < filetest.tar
./selfhosted.sh backup > backup.txt
dump=$(sed -n 's/^Written \(backups\/[^ ]*\.dump\)\..*/\1/p' backup.txt)
[[ -s $dump && $(stat -c %a "$dump") == 600 ]] && ok 'a backup, readable by its owner only' || fail "backup: $(cat backup.txt)"
files_tar=${dump%.dump}.files.tar
[[ -s $files_tar && $(stat -c %a "$files_tar") == 600 ]] && tar -tf "$files_tar" | grep -qx './c1/f1' &&
    ok 'the files added with add-file, backed up next to the dump' || fail "the files' backup: $(cat backup.txt)"
# Changed after the backup, for the restore to undo: a company that isn't in the dump, the backed-up file gone from the
# volume (through a container of the kit's PostgreSQL image mounting it), another file added since
psql_in() { docker compose -p "$project" exec -T postgres psql -tA -v ON_ERROR_STOP=1 -U postgres -d "$1" -c "$2"; }
after_id=0c000000-0000-4000-8000-000000000002
psql_in wmanager "INSERT INTO companies (id, name) VALUES ('$after_id', 'CI after the backup')" > /dev/null
pg_image=$(sed -n 's|^ *image: *\(postgres:[^ ]*\).*|\1|p' docker-compose.yml | head -1)
docker run --rm --label "com.docker.compose.project.working_dir=$PWD" --entrypoint rm -v "${project}_files-data:/files" \
    "$pg_image" -f /files/c1/f1
mkdir -p filetest2/c2 && echo 'a newer driver' > filetest2/c2/f2
tar -C filetest2 -cf filetest2.tar . && docker cp -a - "$server_id":/var/lib/wmanager/files < filetest2.tar
file_in() { docker cp "$(docker compose -p "$project" ps -q wmanager)":/var/lib/wmanager/files/"$1" - 2>/dev/null | tar -xO 2>/dev/null; }
[[ $(psql_in wmanager "SELECT count(*) FROM companies WHERE id = '$after_id'") == 1 && -z $(file_in c1/f1) &&
   $(file_in c2/f2) == 'a newer driver' ]] && ok 'changed after the backup' || fail 'the changes after the backup'
head -c 2000 "$dump" > backups/broken.dump
if ./selfhosted.sh restore backups/broken.dump > broken.txt 2>&1; then
    fail 'a broken dump restored'
else
    [[ $(signin "$owner_pw") == "303 $purl/signin/totp" ]] && ok 'a broken dump leaves the server as it was' ||
        fail "after a broken dump: $(cat broken.txt)"
fi
# Never while a backup runs (its lock held here, by flock itself: -o, so that its end frees the lock)
flock -o backups/.lock sleep 30 & locker=$!
sleep 1
if ./selfhosted.sh restore "$dump" > locked.txt 2>&1; then fail 'a restore while a backup runs'
elif grep -q 'a backup is running' locked.txt; then ok 'a restore refuses while a backup runs'
else fail "a restore while a backup runs: $(cat locked.txt)"; fi
kill "$locker" 2>/dev/null || true; wait "$locker" 2>/dev/null || true
# A session that stays connected to the database (an operator's psql) is ended for the swap, not a reason to fail
docker compose -p "$project" exec -T postgres psql -U postgres -d wmanager -c 'SELECT pg_sleep(300)' > /dev/null 2>&1 & held=$!
for _ in $(seq 1 30); do
    [[ $(docker compose -p "$project" exec -T postgres psql -tA -U postgres -d postgres -c \
        "SELECT count(*) FROM pg_stat_activity WHERE datname = 'wmanager' AND query LIKE '%pg_sleep(300)%' AND pid <> pg_backend_pid()") == 1 ]] && break
    sleep 1
done
if ./selfhosted.sh restore "$dump" > restore.txt 2>&1; then
    kill "$held" 2>/dev/null || true; wait "$held" 2>/dev/null || true   # ended already by the restore, as it should
    for _ in $(seq 1 60); do [[ $(panel -o /dev/null -w '%{http_code}' "$purl/healthz") == 200 ]] && break; sleep 1; done
    [[ $(signin "$owner_pw") == "303 $purl/signin/totp" ]] && ok 'after a restore the owner still signs in' || fail 'sign-in after the restore'
    # The dump's data in use, the database before it kept aside
    [[ $(psql_in wmanager "SELECT count(*) FROM companies WHERE id = '$after_id'") == 0 ]] &&
        ok "the restore brings the dump's database back (the company made after it gone)" || fail 'the restore left the database as it was'
    [[ $(psql_in wmanager_old "SELECT count(*) FROM companies WHERE id = '$after_id'") == 1 ]] &&
        ok 'the database before the restore is kept as wmanager_old' || fail 'no wmanager_old with the database before the restore'
    # The backup's files put back, those added since kept
    [[ $(file_in c1/f1) == 'a driver' && $(file_in c2/f2) == 'a newer driver' ]] &&
        ok "the restore puts the backup's files back, next to those added since" || fail 'the files after the restore'
    for _ in $(seq 1 90); do
        [[ $(g "https://grafana.localhost:$https_port/api/datasources/uid/pg-wmanager-server/health") == *'"status":"OK"'* ]] && break
        sleep 1
    done
    # 0 computers here; the policy that shows them to Grafana's role is there (without it, 0 rows too)
    [[ $(sql_value 'SELECT count(*) AS n FROM computers') == 0 &&
       $(docker compose -p "$project" exec -T postgres psql -tA -U postgres -d wmanager -c \
           "SELECT count(*) FROM pg_policies WHERE tablename = 'computers' AND policyname = 'computers_monitor'") == 1 ]] &&
        ok "after a restore Grafana reads the computers again" || fail "Grafana after the restore: $(sql_value 'SELECT count(*) FROM computers')"
else
    kill "$held" 2>/dev/null || true; wait "$held" 2>/dev/null || true   # ended already by the restore, as it should
    fail "restore: $(cat restore.txt)"
fi
# A second restore: the first one's fallback dropped only now, the database before it kept as wmanager_old; the server
# up either way
db_list() { docker compose -p "$project" exec -T postgres psql -tA -U postgres -d postgres -c \
    "SELECT string_agg(datname, ' ' ORDER BY datname) FROM pg_database WHERE datname LIKE 'wmanager%'"; }
if ./selfhosted.sh restore "$dump" > restore2.txt 2>&1 && [[ $(db_list) == 'wmanager wmanager_old' ]]; then
    ok 'a second restore keeps the database before it as wmanager_old, nothing else'
else
    fail "a second restore: $(db_list) $(cat restore2.txt)"
fi
for _ in $(seq 1 60); do [[ $(panel -o /dev/null -w '%{http_code}' "$purl/healthz") == 200 ]] && break; sleep 1; done
[[ $(signin "$owner_pw") == "303 $purl/signin/totp" ]] && ok 'the server up after the restores' || fail 'the server after the restores'
# Backups older than WMANAGER_BACKUP_KEEP_DAYS (30 by default) go at the next backup, never the new one; a .partial
# of a backup cut short after a day; with 0, all are kept
old_backups() {
    touch -d '40 days ago' backups/wmanager-20200101T000000Z.dump backups/wmanager-20200101T000000Z.files.tar
    touch -d '2 days ago' backups/wmanager-20200102T000000Z.dump.partial
    touch backups/wmanager-20200103T000000Z.dump.partial
}
old_backups
if ./selfhosted.sh backup > backup2.txt 2>&1; then
    new=$(sed -n 's/^Written \(backups\/[^ ]*\.dump\)\..*/\1/p' backup2.txt)
    [[ ! -e backups/wmanager-20200101T000000Z.dump && ! -e backups/wmanager-20200101T000000Z.files.tar &&
       ! -e backups/wmanager-20200102T000000Z.dump.partial && -e backups/wmanager-20200103T000000Z.dump.partial &&
       -s $new && -s ${new%.dump}.files.tar && -s $dump && -s $files_tar ]] &&
        ok 'backups older than 30 days deleted at the next backup, the newer kept' || fail "the backups kept: $(ls backups) $(cat backup2.txt)"
else
    fail "the second backup: $(cat backup2.txt)"
fi
old_backups
WMANAGER_BACKUP_KEEP_DAYS=0 ./selfhosted.sh backup > backup3.txt 2>&1 && [[ -e backups/wmanager-20200101T000000Z.dump &&
    -e backups/wmanager-20200101T000000Z.files.tar ]] && ok 'WMANAGER_BACKUP_KEEP_DAYS=0 keeps every backup' ||
    fail "WMANAGER_BACKUP_KEEP_DAYS=0: $(ls backups) $(cat backup3.txt)"

# --- PostgreSQL's major: a kit on 17, as it ran before, moved to 19 (docs/postgres-major.md) ----------------------
# The kit taken down, its volumes with it; then the kit before the move: 17 with its volume at
# /var/lib/postgresql/data, the image of 17 the script pins for a move
docker compose -p "$project" down -v >/dev/null 2>&1
old_pg=$(sed -n 's/^ *\[17\]=\(postgres:[^ ]*\)$/\1/p' selfhosted.sh)
printf 'services:\n  postgres:\n    image: %s\n    volumes: !override\n      - ./postgres/init.sh:/docker-entrypoint-initdb.d/init.sh:ro\n      - postgres-data:/var/lib/postgresql/data\n  roles:\n    image: %s\n' \
    "$old_pg" "$old_pg" > old-kit.yml
old_kit() { docker compose -p "$project" -f docker-compose.yml -f old-kit.yml "$@"; }
on_pg_volume() {
    docker run --rm --label "com.docker.compose.project.working_dir=$PWD" --network none -v "${project}_postgres-data:/v" \
        --entrypoint sh "$pg_image" -c "$1"
}
panel_up() { for _ in $(seq 1 180); do [[ $(panel -o /dev/null -w '%{http_code}' "$purl/healthz") == 200 ]] && return 0; sleep 1; done; return 1; }
on_major() {   # <major>: the server answers, the owner signs in, the company made on 17 is there, PostgreSQL is <major>
    panel_up && [[ $(signin "$owner_pw") == "303 $purl/signin/totp" &&
        $(psql_in wmanager "SELECT name FROM companies WHERE id = '$moved_id'") == 'CI on 17' &&
        $(psql_in postgres 'SHOW server_version') == "$1".* ]]
}
refused() {   # the kit's 19 doesn't start beside 17's files: its image says why
    docker compose -p "$project" up -d --no-deps postgres > up19.txt 2>&1 || true
    for _ in $(seq 1 60); do
        logs=$(docker compose -p "$project" logs postgres 2>&1 || true)
        [[ $logs == *'appears to be PostgreSQL data'* ]] && return 0
        sleep 1
    done
    return 1
}
moved_id=0c000000-0000-4000-8000-000000000017
if old_kit up -d --build > old-up.txt 2>&1 && panel_up; then
    owner_pw=$(openssl rand -hex 12)
    printf '%s\n' "$owner_pw" | ./selfhosted.sh create-owner owner@example.test > /dev/null
    psql_in wmanager "INSERT INTO companies (id, name) VALUES ('$moved_id', 'CI on 17')" > /dev/null
    on_major 17 && ok 'the kit as before: PostgreSQL 17, the owner and a company' || fail 'the kit on 17'
else
    fail "the kit on 17 didn't start: $(tail -5 old-up.txt)"
fi
# The kit updated (its compose file names 19): init stops, saying what to run; 19 alone refuses 17's files
if ./selfhosted.sh init > init-old.txt 2>&1; then fail 'init went on with 17 in the volume'
elif grep -q 'run ./selfhosted.sh upgrade-postgres' init-old.txt; then ok 'init stops, saying to run upgrade-postgres'
else fail "init with 17 in the volume: $(cat init-old.txt)"; fi
refused && ok "19 refuses to start beside 17's files" || fail "19 beside 17's files: $(tail -5 up19.txt)"
# Cut short at its worst moment, after the restore and the counts, before the rename: no trap runs; 19/new is there,
# 17 as it was, and the kit's 19 still refuses
move_cut() {
    WMANAGER_UPGRADE_DIE_AT=before-rename ./selfhosted.sh upgrade-postgres > cut.txt 2>&1 && return 1
    [[ $(on_pg_volume 'cat /v/PG_VERSION; cat /v/19/new/PG_VERSION; [ -s /v/19/docker/PG_VERSION ] || echo none') == $'17\n19\nnone' ]] &&
        refused
}
move_cut && ok 'a move cut short before the rename: 17 as it was, 19 still refuses' || fail "a move cut short: $(tail -5 cut.txt)"
if ./selfhosted.sh upgrade-postgres > move.txt 2>&1 && grep -q 'Removed 19/new, left by a move cut short' move.txt &&
        grep -q "rows the same in both" move.txt && on_major 19; then
    ok "the move: on 19 the owner signs in and the company made on 17 is there"
else
    fail "the move: $(tail -8 move.txt)"
fi
ls backups/wmanager-*-pg17.dump > /dev/null 2>&1 && ok "the move's backup of 17, in backups/" || fail "no backup of 17: $(ls backups)"
[[ $(on_pg_volume 'cat /v/PG_VERSION /v/19/docker/PG_VERSION') == $'17\n19' ]] && ok "17's files kept beside 19's" ||
    fail "the volume after the move: $(on_pg_volume 'ls /v /v/19')"
./selfhosted.sh init > init-moved.txt 2>&1 && grep -q 'upgrade-postgres forget removes them' init-moved.txt &&
    ok "init reminds that 17's files are kept" || fail "init after the move: $(tail -3 init-moved.txt)"
# Back: a dump of 19, its folder 19/undone; the previous kit starts on 17's files with what it had
if ./selfhosted.sh upgrade-postgres back > back.txt 2>&1 && ls backups/wmanager-*-pg19.dump > /dev/null 2>&1 &&
        [[ $(on_pg_volume 'cat /v/19/undone/PG_VERSION; [ -e /v/19/docker/PG_VERSION ] || echo none') == $'19\nnone' ]] &&
        old_kit up -d > old-up2.txt 2>&1 && on_major 17; then
    ok 'back: a dump of 19, then the previous kit on 17 with its data'
else
    fail "back: $(tail -5 back.txt) $(tail -3 old-up2.txt 2>/dev/null)"
fi
# Again: refused while 19/undone is kept; forget removes only it (17 in use); cut short once, then the move
if ./selfhosted.sh upgrade-postgres > again.txt 2>&1; then fail 'a move with 19/undone kept'
elif grep -q 'forget removes it' again.txt; then ok 'a move refuses while 19/undone is kept'
else fail "a move with 19/undone: $(tail -3 again.txt)"; fi
./selfhosted.sh upgrade-postgres forget > forget1.txt 2>&1 && grep -q 'Removed 19/undone' forget1.txt &&
    ! grep -q "Removed PostgreSQL 17's files" forget1.txt && [[ $(on_pg_volume 'cat /v/PG_VERSION; ls /v/19') == 17 ]] &&
    ok "forget after back removes 19/undone only" || fail "forget after back: $(cat forget1.txt)"
old_kit down > /dev/null 2>&1
move_cut && ./selfhosted.sh upgrade-postgres > move2.txt 2>&1 && on_major 19 &&
    ok 'from a kit taken down (docker compose down), cut short again, then moved: on 19 with the data' ||
    fail "the second move: $(tail -5 move2.txt)"
# Forget: 17's files gone, 19 running on
if ./selfhosted.sh upgrade-postgres forget > forget2.txt 2>&1 && grep -q "Removed PostgreSQL 17's files" forget2.txt &&
        [[ $(on_pg_volume 'ls -A /v; cat /v/19/docker/PG_VERSION') == $'19\n19' ]] && on_major 19; then
    ok "forget removes 17's files, the server on 19 as before"
else
    fail "forget: $(cat forget2.txt) $(on_pg_volume 'ls -A /v')"
fi
./selfhosted.sh init > init-done.txt 2>&1 && ! grep -q 'upgrade-postgres' init-done.txt &&
    ok 'init has nothing to say about PostgreSQL then' || fail "init after forget: $(tail -3 init-done.txt)"

if (( failures > 0 )); then
    docker compose -p "$project" logs --tail 30
    echo "$failures checks failed"
    exit 1
fi
echo 'All checks passed.'

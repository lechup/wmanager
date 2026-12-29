# selfhosted.sh restore: a failure while swapping the databases leaves the server and Grafana stopped, with the fallback already dropped

- Severity: important
- Confidence: confirmed (the control flow); plausible (how often the rename meets another session)
- Where: examples/selfhosted/selfhosted.sh:361-363 (and 373); docs/server.md:1269-1271

## What is wrong
```bash
docker compose stop wmanager grafana
sql -c "DROP DATABASE IF EXISTS wmanager_old WITH (FORCE)" -c "ALTER DATABASE wmanager RENAME TO wmanager_old" \
    -c "ALTER DATABASE wmanager_new RENAME TO wmanager"
...
docker compose up -d wmanager grafana
```
The script runs under `set -euo pipefail` and has no trap. `sql` uses `ON_ERROR_STOP=1`, and psql runs each `-c` as its own transaction. So:

- `wmanager_old` (the database kept "until the next restore" as the way back) is dropped **before** it is known that the swap will work.
- `ALTER DATABASE wmanager RENAME` fails with `database "wmanager" is being accessed by other users` when any session is still connected to it. `docker compose stop` only stops the two containers; it doesn't end other sessions: a `./selfhosted.sh backup` running from cron (`pg_dump`), an operator's `psql`, or a backend still finishing a long statement for a client that was just killed (PostgreSQL notices a vanished client only when it next reads or writes the socket).
- On that failure the script exits at once: `wmanager` and `grafana` stay stopped, `wmanager_new` stays behind, `wmanager_old` is gone. Nothing tells the operator that the only thing needed is `docker compose up -d`.

docs/server.md promises "A dump that doesn't restore leaves everything as it was".

## How it fails
Nightly cron runs `./selfhosted.sh backup` at 02:00; the operator starts a restore at 02:00:30 to undo a mistake. `pg_restore` into `wmanager_new` works, the server is stopped, the rename fails because `pg_dump` is connected. The panel and every agent's contact are down until someone works out what happened; the previous `wmanager_old` no longer exists.

## How to fix
- Restart the services on any exit after they were stopped:
  ```bash
  docker compose stop wmanager grafana
  trap 'docker compose up -d wmanager grafana' EXIT
  ```
  (and say in the error path that the database in use is unchanged).
- End the other sessions of `wmanager` right before the swap, and do both renames in one transaction (ALTER DATABASE ... RENAME is allowed inside one), so there is never a moment without a database named `wmanager`:
  ```bash
  sql -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname IN ('wmanager','wmanager_old') AND pid <> pg_backend_pid()"
  sql -c "ALTER DATABASE wmanager_old RENAME TO wmanager_old_gone" 2>/dev/null || true   # if there is one
  sql --single-transaction -c "ALTER DATABASE wmanager RENAME TO wmanager_old" -c "ALTER DATABASE wmanager_new RENAME TO wmanager"
  sql -c "DROP DATABASE IF EXISTS wmanager_old_gone WITH (FORCE)"
  ```
  The older fallback is dropped only after the swap succeeded.
- Refuse to start a restore while `backups/*.partial` exists (a backup is running), or take a lock file shared by `backup` and `restore`.

## How to test
In tests/ci/check-selfhosted.sh: open a session that stays connected (`docker compose exec -T postgres psql -U postgres -d wmanager -c 'SELECT pg_sleep(120)' &`), run `./selfhosted.sh restore "$dump"`, and check that it either succeeds or fails with `wmanager` running again and the sign-in still working; and that `wmanager_old` exists afterwards in both cases.

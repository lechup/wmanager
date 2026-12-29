# CI's restore check can't fail when `selfhosted.sh restore` restores nothing

- Severity: minor
- Confidence: confirmed
- Where: tests/ci/check-selfhosted.sh:212-242

## What is wrong
The test takes a backup and restores it straight away, with nothing changed in between:

```bash
./selfhosted.sh backup > backup.txt
...
if ./selfhosted.sh restore "$dump" > restore.txt 2>&1; then
    ... 'after a restore the owner still signs in'
    ... 'after a restore the files added with add-file are still there'
    ... "after a restore Grafana reads the computers again"
```
The owner could sign in before, the file `c1/f1` was in the volume before, Grafana's role read the table before. A `cmd_restore` that returned 0 without touching the database or the volume (or that restored into `wmanager_new` and forgot the swap, or swapped the wrong way) passes all three. What the checks do prove is that a restore doesn't break a working server; they don't prove that the dump's data comes back, which is the one thing a restore is for.

## How it fails
A change to `cmd_restore` breaks the rename (say `wmanager_new` is created but the two `ALTER DATABASE` lines are lost in an edit, or `pg_restore` silently restores the schema only). CI stays green; the first operator who needs a backup finds out.

## How to fix
Change the state between the backup and the restore, and check that the restore undoes it:

```bash
./selfhosted.sh backup > backup.txt
# after the backup: a second account, and a second file
docker compose -p "$project" exec -T postgres psql -q -v ON_ERROR_STOP=1 -U postgres -d wmanager \
    -c "UPDATE accounts SET email = 'changed@example.test' WHERE email = 'owner@example.test'"
[[ $(signin "$owner_pw") == '401 ' ]] || fail 'the change before the restore'
./selfhosted.sh restore "$dump"
[[ $(signin "$owner_pw") == "303 $purl/signin/totp" ]] && ok 'the restore brings the dump back' || fail ...
[[ $(docker compose ... psql -tA -U postgres -d postgres -c "SELECT count(*) FROM pg_database WHERE datname = 'wmanager_old'") == 1 ]] \
    && ok 'the database before the restore is kept as wmanager_old' || fail ...
```
For the files: add `c2/f2` to the volume after the backup and delete nothing; after the restore both `c1/f1` (from the tar) and `c2/f2` (added since) must be there, which is what docs/server.md promises. To prove the tar is really copied back, restore once into a fresh project's empty volume (or remove `c1/f1` through a helper container mounting the volume) and look for `c1/f1`.

## How to test
Temporarily make `cmd_restore` return right after `pg_restore` (no swap): the changed check must fail, where today's passes.

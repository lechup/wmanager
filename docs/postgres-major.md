# Design: the kit's PostgreSQL to a new major version

> **Status: accepted 2026-12-30, and built: the kit runs 19 ([A new major version of
> PostgreSQL](server.md#a-new-major-version-of-postgresql)).** Its three decisions were taken when asked the same day.
> It was revised after a review, which found that 19 would refuse 17's files moved to `17/docker` and that a move cut
> short could leave an empty 19 for the kit to start on. The second part of its trial covers the revised way. Planned
> before 2.0 (decided 2026-12-30, when Dependabot proposed PostgreSQL 19 in #287); Dependabot proposes only the kit's
> major's minor versions (#296).

## Why now

The self-hosting kit (`examples/selfhosted`) runs PostgreSQL 17 (17.12). The community supports a major version for
five years: 17 until November 2029, 18 until November 2030, 19 (released 2026-11-19) until about November 2031. 2.0 is
the first release anyone will install, so moving before it means every company's kit starts on 19, and the move is
built and tested once, for the kits run before 2.0 and for the next major after 19.

A new major can't open an older one's files. Dependabot's #287 (17.12 to 19.0) failed CI for a second reason too:
from 18 on, the official image keeps its data in a folder of each major version (`PGDATA=/var/lib/postgresql/19/docker`)
and wants its volume at `/var/lib/postgresql`. Mounted at the kit's `/var/lib/postgresql/data`, it refuses to start.

## Decisions (the owner's, 2026-12-30, the proposed options)

1. **19, at its newest minor version.** The kit names `postgres:19.x` by version and digest, the newest minor when this
   is built and again before 2.0 (19.1 is due in February 2027).
2. **A dump and a restore, not `pg_upgrade`.** The kit's own backup (`pg_dump --format custom` of the database
   `wmanager`) is restored into a new 19 as the kit's `restore` does it. Only the official images are used. At a kit's
   size this takes minutes. `pg_upgrade --link` would be quicker for a large database, but it needs an image with both
   versions, which we would build ourselves, and 19 turns on data checksums by default where 17 had them off, so the
   two clusters would differ in a setting `pg_upgrade` requires to match.
3. **A command of its own: `./selfhosted.sh upgrade-postgres`.** It makes a backup first, then moves the data and checks
   it. The old data stays beside the new one until `./selfhosted.sh upgrade-postgres forget` removes it, and
   `./selfhosted.sh upgrade-postgres back` returns to it. `./selfhosted.sh init`, which the docs say to run after each
   update of the kit, only tells you to run the command and stops. `docker compose up` alone never starts the kit
   empty: the 19 image refuses to start while it finds an older major's data and its own folder is empty, and the
   command makes 19's folder only once it holds the restored, checked database (trial below).

## How it works

The 19 image keeps its data in `/var/lib/postgresql/19/docker`, its default `PGDATA`. When that folder is empty, it
looks for an older major's `PG_VERSION` at the volume's top, in `data` and in any `*/docker`, and refuses to start if
it finds one. It doesn't look when `PGDATA` is set to another folder. The command relies on both behaviours: 17's
files stay where they are at the volume's top, and 19 is built in `19/new`, which compose never uses. Only a checked
`19/new` becomes `19/docker`, by a single rename.

```mermaid
flowchart TD
    pull["git pull: the kit names PostgreSQL 19"] --> init["./selfhosted.sh init"]
    init -->|"the volume holds 17's files, no 19/docker"| tell["says: run ./selfhosted.sh upgrade-postgres; stops"]
    tell --> up["./selfhosted.sh upgrade-postgres"]
    up --> check["checks: no backup running; room for the dump in backups/ and a copy in Docker's volume; no 19/undone"]
    check --> stop["docker compose stop: the whole kit, PostgreSQL too"]
    stop --> old["17, its image pinned in selfhosted.sh, on the volume as before"]
    old --> dump["each table's rows counted; the kit's backup: backups/wmanager-TIME-pg17.dump and the files' tar"]
    dump --> new["19 with PGDATA 19/new, beside 17: init.sh makes the roles and an empty wmanager; roles.sh"]
    new --> restore["pg_restore into that wmanager, as wmanager_owner, in one transaction"]
    restore --> verify["each table's rows counted again, before any migration"]
    verify -->|"the same"| rename["19/new renamed 19/docker (mv -T)"]
    rename --> start["docker compose up -d: the migrations, wmanager-server, Grafana; 17's files kept"]
    verify -->|"differ, or a step failed"| drop["19/new removed; 17 as it was; the kit not started"]
    start --> forget["later: upgrade-postgres forget removes 17's files"]
    start --> back["or: upgrade-postgres back, then the previous kit"]
```

- **The volume.** The kit's volume `postgres-data` keeps its name and is mounted at `/var/lib/postgresql`, as the
  image wants. A kit from before keeps 17's files at the volume's top, and the command leaves them there. 19 is built
  in `19/new` beside them. Both copies stay in the one volume until `forget`.
- **Interrupted anywhere, the kit never starts empty.** Until the rename there is no database in `19/docker`, and
  19's own start refuses because of 17's files at the top. A refused start makes an empty `19/docker` folder, which
  `mv -T` replaces in one rename; a folder that isn't empty makes the rename fail. After the rename, `19/docker` holds
  the whole restored database. A new run first removes a `19/new` left by an earlier one.
- **Compose's names, the command's images.** The command works through a compose file of its own, added to the
  kit's (`docker compose -f docker-compose.yml -f <its own>`, `!override` of the volumes: Compose 2.24.4 or later). The
  file gives the service `postgres` 17's image and old mount for the dump, then 19 with `PGDATA` set to `19/new`. So
  the volume's name (the compose project's), the network and the secrets are the kit's. `roles.sh` runs through
  `docker compose run --rm --no-deps roles`, so nothing that depends on it (the migrations, the server) starts.
  `selfhosted.sh` names 17's image by version and digest. `tests/ci/check-pins.sh` is extended to check that file.
  Dependabot doesn't read it, so 17's pin is moved by hand (any 17.x opens 17's files).
- **The restore.** The restore goes straight into the empty `wmanager` that `init.sh` made, with
  `pg_restore --role wmanager_owner --single-transaction --exit-on-error`. It is not `cmd_restore`: there is no
  database swap and no start again if it fails. The dump holds the grants to `wmanager_runtime` and to
  `wmanager_monitor`, so the roles are made first. `init.sh` and `roles.sh` make them from the same secrets, and with
  them their settings and the database's grants. What a dump of `wmanager` doesn't carry stays behind with 17:
  another database (a `wmanager_old` from an earlier `restore`) and anything made by hand. The command lists any other
  database it finds.
- **The checks.** Each table's exact row count is taken in 17 before the dump, and again in 19 right after the
  restore, before any migration. A pull can bring new migrations, and those may change rows. Any difference, or any
  step failing, removes `19/new` and leaves 17 as it was. The kit isn't started, and you can run the command again or
  check out the previous kit. Once the counts match, the rename is made, then `docker compose up -d` runs the
  migrations and starts the server and Grafana.
- **The disk.** The command checks two filesystems: the one holding `backups/` for the dump, and Docker's, holding the
  volume, for a second copy of the database (its size as 17 reports it).
- **Back.** `upgrade-postgres back` stops the kit and makes a dump of 19 (`backups/wmanager-TIME-pg19.dump`, which
  restores only on 19 or later). It then renames `19/docker` to `19/undone` and prints the commit to check out: the
  kit's last commit whose compose file names 17. On that commit's kit, 17 opens its files at the volume's top as before,
  with the `19` folder inside its data, which it ignores. Whatever the server wrote on 19 is in that dump only. Loki's
  audit heads from those days are newer than 17's audit log, as after a restore of an older dump. A new
  `upgrade-postgres` refuses while `19/undone` exists; `forget` removes it first.
- **Forget.** `upgrade-postgres forget` removes 17's files from the volume's top (everything but the majors' folders)
  and any `19/undone`, once you have checked the server. `init` reminds you while 17's files are kept.
- **Backups.** `backup` and `restore` are unchanged; they work within one major. A dump made on 17 also restores on 19
  (the trial's), so an old backup isn't lost.
- **Later majors.** The command isn't tied to 17 and 19. It takes the older major whose files it finds, at the
  volume's top or in `<major>/docker`, with that major's image pinned in `selfhosted.sh`. It builds the major the kit
  names in `<new>/new` and renames it to `<new>/docker` in the same way.

The same move is made where the repository runs PostgreSQL for tests: CI's service (`.github/workflows/tests.yml`),
the local test database (`wmanager-test-db`, named in `server/internal/store/storetest/storetest.go` and
[Testing](testing.md)), and the kit's `roles` service, which uses the image for `psql`. Dependabot keeps ignoring
PostgreSQL's majors, and proposes 19's minor versions with the kit's other images.

## Trial (2026-12-30)

The trial ran in throwaway containers of this project, with no ports published, and removed them afterwards. It used
the kit's `init.sh` and `roles.sh` and the server's 79 migrations (94 tables), plus 100 000 rows of a table of the
trial's. Its second part was run after a review of this design and covers the way described above.

| What | Result |
| --- | --- |
| 17.12 as the kit runs it | started, data checksums off |
| the kit's backup (`pg_dump --format custom`) | 2.6 MB in about 1 s |
| 19.0 with its volume at the kit's `/var/lib/postgresql/data` | refused to start (the image's message: 18+ keeps its data in a folder of each major), as in #287 |
| 19.0 at its default `PGDATA`, the volume at `/var/lib/postgresql` with 17's files at its top | refused to start: "there appears to be PostgreSQL data in /var/lib/postgresql" |
| 19.0 with `PGDATA=/var/lib/postgresql/19/new`, 17's files at the top | started (the image doesn't look for older data then), data checksums on; `init.sh` and `roles.sh` made the roles |
| the dump restored into `init.sh`'s empty `wmanager` (`pg_restore --role wmanager_owner --single-transaction --exit-on-error`) | exit 0 in about 1 s; each of the 95 tables' rows the same, counted in 17 and in 19 |
| 19.0 at its default `PGDATA`, with 17's files at the top and `19/new` holding the restored database | refused to start, leaving an empty `19/docker` folder |
| `mv -T 19/new 19/docker` (over that empty folder), then 19.0 at its default `PGDATA` | started on the restored database (`data_directory` `/var/lib/postgresql/19/docker`) |
| the server's `migrate` on 19 | "the database is up to date" |
| the schema (`pg_dump --schema-only`), 17 against 19 | the same but for one CHECK constraint's parentheses, as 19 prints it |
| the server's own role (`wmanager`) on 19 | reads the rows its grants give it |
| back: `19/docker` renamed `19/undone`, 17 with the old mount | started; each table's rows as before the move |

Not tried yet: a kit's whole move through the command, with the compose file of its own, and the server's data
after it. These come with the build, in CI's test of the kit.

## The build

One pull request:

- **The kit:** `postgres` and `roles` at 19.x, the volume at `/var/lib/postgresql`, and the commands
  `upgrade-postgres`, `upgrade-postgres back` and `upgrade-postgres forget` in `selfhosted.sh`, with its compose file
  for the move. `init` gets its check.
- **The pins:** 17's image in `selfhosted.sh`, and `tests/ci/check-pins.sh` extended to check it.
- **The tests' PostgreSQL** at 19: CI's service, `storetest.go`'s comment, the local test database.
- **CI's test of the kit** (`tests/ci/check-selfhosted.sh`) gets a new case. It starts a kit on 17 the way the kit
  ran before, adds a company through the server, and runs `upgrade-postgres`. Then it checks the company and the
  server, runs `back` and the previous kit, then `upgrade-postgres` again and `forget`. Each run of the command is cut
  short once in the middle, before the rename, and the case checks that nothing starts until the command is run again.
- **Docs:** [Self-hosting](server.md) gets the command and the steps of an update across a major; its "17" becomes
  19. [Architecture](architecture.md) is checked.

The stage-8 full VM test then runs on the kit at 19 with the next release's test, v1.5's.

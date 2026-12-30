# Design: the kit's PostgreSQL to a new major version

> **Status: draft for the owner's acceptance (2026-12-30).** Its three decisions were taken when asked the same day;
> its trial is below. Planned before 2.0 (decided 2026-12-30, when Dependabot proposed PostgreSQL 19 in #287). Until
> it is built, the kit stays at 17 and Dependabot proposes only 17's minor versions (#296).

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
   update of the kit, only tells you to run the command and stops. `docker compose up` alone can't open the old data,
   because the 19 image refuses to start on it (trial below), so nothing ever starts empty beside it.

## How it works

```mermaid
flowchart TD
    pull["git pull: the kit names PostgreSQL 19"] --> init["./selfhosted.sh init"]
    init -->|"the volume holds 17's files"| tell["says: run ./selfhosted.sh upgrade-postgres; stops"]
    tell --> up["./selfhosted.sh upgrade-postgres"]
    up --> check["checks: no backup running, disk free for a copy, the old major known"]
    check --> stop["stops wmanager-server and Grafana"]
    stop --> old["the old image (17) on the volume, as before"]
    old --> dump["the kit's backup: backups/wmanager-TIME-pg17.dump; each table's row count kept"]
    dump --> aside["17's files moved aside in the volume, to 17/docker"]
    aside --> new["PostgreSQL 19 starts: an empty 19/docker; init.sh and roles.sh make the roles"]
    new --> restore["pg_restore as wmanager_owner, in one transaction"]
    restore --> verify["the migrations up to date; each table's row count as kept"]
    verify -->|"same"| start["wmanager-server and Grafana started; 17's files kept"]
    verify -->|"differs, or a step failed"| keep["stops; 17's files untouched: upgrade-postgres back"]
    start --> forget["later: upgrade-postgres forget removes 17/docker"]
    start --> back["or: upgrade-postgres back, then the previous kit"]
```

- **The volume.** The kit's volume `postgres-data` keeps its name and is mounted at `/var/lib/postgresql`, as the
  image wants. A kit from before keeps 17's files at the volume's top. The command moves them into `17/docker`, the
  folder the image's own layout gives 17. 19 then makes `19/docker` beside it. Both stay in the one volume until
  `forget`, so the disk needs room for a second copy of the database (the command checks before it starts).
- **The old image.** `selfhosted.sh` names the previous major's image by version and digest (17.12's now), checked by
  `tests/ci/check-pins.sh` as the kit's images are. The command runs it with `docker run`, not compose: compose names
  only 19.
- **The checks.** Before the dump, the command counts each table's rows in 17 and keeps the counts. After the restore
  and the migrations (`wmanager-server migrate`: "up to date"), it counts them again in 19. Any difference stops it
  before the server starts, with 17's files untouched.
- **Back.** `upgrade-postgres back` stops the kit, moves 19's files aside (`19/docker-undone`, removed by `forget`),
  and moves 17's back to the volume's top. You then check out the previous kit (`git checkout <its tag>`) and start it.
  Whatever the server wrote on 19 is lost going back; the dump of that moment is in `backups/`.
- **Forget.** `upgrade-postgres forget` removes `17/docker` (and `19/docker-undone`) once you have checked the server.
  `init` reminds you while they are kept.
- **Backups.** `backup` and `restore` are unchanged; they work within one major. A dump made on 17 also restores on 19
  (the trial's), so an old backup isn't lost.
- **Later majors.** The command isn't tied to 17 and 19. It takes whatever older major the volume holds (at its top or
  in `<major>/docker`), with that major's image pinned in `selfhosted.sh`, and moves it to the major the kit names.

The same move is made where the repository runs PostgreSQL for tests: CI's service (`.github/workflows/tests.yml`),
the local test database (`wmanager-test-db`, [Testing](testing.md)), and the kit's `roles` service, which uses the
image for `psql`. Dependabot keeps ignoring PostgreSQL's majors, and proposes 19's minor versions with the kit's other
images.

## Trial (2026-12-30)

The trial ran in throwaway containers of this project, with no ports published, and removed them afterwards. It used
the kit's `init.sh` and `roles.sh` and the server's 79 migrations (94 tables), plus 100 000 rows of a table of the
trial's.

| What | Result |
| --- | --- |
| 17.12 as the kit runs it | started, data checksums off |
| the kit's backup (`pg_dump --format custom`) | 2.6 MB in about 1 s |
| 19.0 with its volume at the kit's `/var/lib/postgresql/data` | refused to start (the image's message: 18+ keeps its data in a folder of each major), as in #287 |
| 19.0 with a copy of 17's volume mounted at `/var/lib/postgresql` | refused to start: "there appears to be PostgreSQL data in /var/lib/postgresql" (nothing started empty) |
| 19.0 on a new volume at `/var/lib/postgresql` | `PGDATA=/var/lib/postgresql/19/docker`, data checksums on; `init.sh` and `roles.sh` made the roles |
| the dump restored (`pg_restore --role wmanager_owner --single-transaction --exit-on-error`) | exit 0 in about 1 s; the 100 000 rows the same (count and an MD5 of all of them) |
| the server's `migrate` on 19 | "the database is up to date" |
| the schema (`pg_dump --schema-only`), 17 against 19 | the same but for one CHECK constraint's parentheses, as 19 prints it |
| the server's own role (`wmanager`) on 19 | reads the rows its grants give it |

Not tried yet: a kit's whole move through the command, and `back` and `forget`. These come with the build, in CI's
test of the kit.

## The build

One pull request:

- **The kit:** `postgres` and `roles` at 19.x, the volume at `/var/lib/postgresql`, and the commands
  `upgrade-postgres`, `upgrade-postgres back` and `upgrade-postgres forget` in `selfhosted.sh`. `init` gets its check.
- **The tests' PostgreSQL** at 19.
- **CI's test of the kit** (`tests/ci/check-selfhosted.sh`) gets a new case. It starts a kit on 17 the way the kit ran
  before, adds a company through the server, and runs `upgrade-postgres`. Then it checks the company and the server,
  and runs `back` and the previous kit, then `upgrade-postgres` again and `forget`.
- **Docs:** [Self-hosting](server.md) gets the command and the steps of an update across a major.
  [Architecture](architecture.md) is checked.

The stage-8 full VM test then runs on the kit at 19 with the next release's test, v1.5's.

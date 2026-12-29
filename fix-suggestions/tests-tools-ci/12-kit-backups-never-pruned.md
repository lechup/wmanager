# The kit's backups pile up for good, while the server's promises about deletion count on them being replaced

- Severity: minor
- Confidence: confirmed (the script and the docs' wording); the impact depends on how an operator schedules backups
- Where: examples/selfhosted/selfhosted.sh:322-343 (`cmd_backup`); docs/server.md:115, :641-642, :810-811, :1259-1276

## What is wrong
`./selfhosted.sh backup` writes a new `backups/wmanager-<UTC time>.dump` and `.files.tar` at each run and never removes an older one; there is no `prune`, no "keep N", and no word in the script's help or in docs/server.md "Backup and restore" about removing old ones. A stale `*.partial` from an interrupted run is never cleaned either.

The same document relies on old backups going away in three places: "a locked computer's wipe is complete only once the server's older backups are gone" (:115), "The backups keep what was deleted until they are themselves replaced" (:641, retention), and the removal of a closed company (:810-811). Each dump holds, in plain form, the secrets' values, BitLocker recovery keys and BIOS passwords of every company (:1273-1274).

So with the kit as shipped, nothing is ever "replaced": a company's data deleted after its closing date, a leaver's records past the retention period and the recovery keys of a wiped laptop stay readable in `backups/` on the same host indefinitely, and the folder grows until the disk that also holds PostgreSQL and Loki is full.

## How it fails
An operator adds `0 2 * * * cd /srv/wmanager/examples/selfhosted && ./selfhosted.sh backup` to cron, as the docs suggest keeping copies. Two years later a company that closed its account 20 months ago (and was told its data is gone 168 hours after the closing date, bar the backups "until they are replaced") is still in 600 dumps on the server.

## How to fix
- Give `backup` a retention of its own: after a successful run, delete dumps (with their `.files.tar`) older than `WMANAGER_BACKUP_KEEP_DAYS` (default e.g. 30; `0` keeps all), and any `*.partial` older than a day:
  ```bash
  keep=${WMANAGER_BACKUP_KEEP_DAYS:-30}
  if (( keep > 0 )); then
      find backups -maxdepth 1 -type f \( -name 'wmanager-*.dump' -o -name 'wmanager-*.files.tar' \) -mtime "+$keep" -delete
  fi
  find backups -maxdepth 1 -type f -name '*.partial' -mtime +1 -delete
  ```
  never deleting the files just written.
- Say in docs/server.md "Backup and restore" how long the kit keeps them, that copies taken off the server need the same limit, and tie the three sentences above to that number (the owner's retention limits could show it).

## How to test
In tests/ci/check-selfhosted.sh: make a dump file dated 40 days back (`touch -d '40 days ago' backups/wmanager-20200101T000000Z.dump` and its `.files.tar`), run `./selfhosted.sh backup`, check the old pair is gone and the new pair is there; with `WMANAGER_BACKUP_KEEP_DAYS=0` the old pair must stay.

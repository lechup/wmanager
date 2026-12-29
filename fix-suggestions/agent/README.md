# agent/ — fix suggestions

| File | Severity | Confidence | Title |
| --- | --- | --- | --- |
| [01-named-mutex-squatting.md](01-named-mutex-squatting.md) | important | confirmed | Any local user can hold the agent's `Global\wmanager-*` mutexes and stop states from being applied and restarts from happening |
| [02-events-send-refused-blocks-forever.md](02-events-send-refused-blocks-forever.md) | important | confirmed | A security-events send the server refuses for good (400/413) is given again for ever, and no event is read meanwhile |
| [03-self-update-orphans-running-jobs.md](03-self-update-orphans-running-jobs.md) | important | confirmed | The agent's own update ends the agent without ending the jobs running: they go on unwatched and are told "cut short" |
| [04-system-jobs-run-in-temp-folder.md](04-system-jobs-run-in-temp-folder.md) | important | plausible | A SYSTEM job's PowerShell runs with its working folder in the system's temp folder, which users can write to on older Windows |
| [05-lenovo-install-command-endless-loop.md](05-lenovo-install-command-endless-loop.md) | minor | confirmed | A Lenovo descriptor's install command with letters that shrink in upper case makes `bios-update fetch` loop for ever |
| [06-update-rollback-counts-time-off.md](06-update-rollback-counts-time-off.md) | minor | plausible | The agent's update is rolled back, and its version never tried again, when the computer was off or asleep over the deadline |
| [07-job-script-read-into-memory-up-to-4gib.md](07-job-script-read-into-memory-up-to-4gib.md) | minor | confirmed | A signed job's script is read into memory with the 4 GiB limit of a state's files |
| [08-bios-file-download-cut-at-ten-minutes.md](08-bios-file-download-cut-at-ten-minutes.md) | minor | confirmed | The 10-minute client timeout made for the catalogs also ends the download of a BIOS file |
| [09-catalog-texts-unbounded-in-bios-update.md](09-catalog-texts-unbounded-in-bios-update.md) | minor | confirmed | A maker's catalog's texts go unclipped into the BIOS update's record, the log and the installer's command line |

Covered: all of `agent/` read (the poll and its checks, the verified copy, releases and the agent's own update, signed jobs, stops and actions and their Windows runners, marks and the lost computer's steps, secrets, logs, inventory, security events, the restart and its notice, networks' work, the folder's and key's security, the service, the installer's commands; firmware, discovery, SNMP and the BIOS password and update by a second pass), `GOOS=windows go vet ./agent/...` clean. Not got to: the embedded PowerShell (`lost.ps1`, `lift.ps1`, `remove.ps1`, `events.ps1`) line by line, `internal/tpmkey` and `internal/certtag` (outside `agent/`), the tests themselves, and nothing was run on Windows (the Windows-only claims are from the code and Windows' documented behaviour).

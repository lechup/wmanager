# Payload review: findings

| File | Severity | Confidence | Title |
|---|---|---|---|
| [01-choco-installer-in-shared-temp.md](01-choco-installer-in-shared-temp.md) | important | confirmed | Chocolatey's installer is saved under a fixed name in SYSTEM's user-writable TEMP and run as SYSTEM unchecked |
| [02-user-scripts-start-in-users-temp.md](02-user-scripts-start-in-users-temp.md) | important | confirmed (code path) | Scripts run in a person's session start in the folder the person's own TEMP variable names |
| [03-system-scripts-run-in-windows-temp.md](03-system-scripts-run-in-windows-temp.md) | important | plausible | Group scripts and jobs run as SYSTEM with a working folder every user can write to |
| [04-script-output-lost-when-child-keeps-pipe.md](04-script-output-lost-when-child-keeps-pipe.md) | minor | confirmed | A script that leaves a program running loses all of its output (and costs 20 seconds) |
| [05-checked-copy-name-collision.md](05-checked-copy-name-collision.md) | minor | confirmed | Two scripts of different groups can get the same checked copy's name: one runs twice, the other never |
| [06-inventory-last-install-time-shifted.md](06-inventory-last-install-time-shifted.md) | minor | confirmed | The inventory's last_install is off by the computer's UTC offset |
| [07-choco-source-password-with-quote.md](07-choco-source-password-with-quote.md) | minor | confirmed | A Chocolatey source's password holding a double quote is passed to choco mangled (Windows PowerShell 5.1) |
| [08-user-process-inherits-all-handles.md](08-user-process-inherits-all-handles.md) | minor | plausible | The process started in a person's session inherits every inheritable handle of the SYSTEM process |
| [09-bios-state-times-change-under-pwsh7.md](09-bios-state-times-change-under-pwsh7.md) | minor | confirmed | Under PowerShell 7 the BIOS password items' "wrong tries since this start" counter resets on every run |
| [10-journal-number-parse-by-culture.md](10-journal-number-parse-by-culture.md) | minor | plausible | Restoring a journaled DWord/QWord parses its text with the computer's culture |

"Confirmed" here means confirmed by reading the code and its call paths: `pwsh` is not installed on the review
machine, so nothing was run (no Pester, no PSScriptAnalyzer, no Windows).

Covered (read in full): every `lib/*.ps1`, the root scripts (`Provision.ps1`, `Update-Packages.ps1`, `Invoke-Jobs.ps1`, `Invoke-Startup.ps1`, `Invoke-Logon.ps1`, `Invoke-Event.ps1`, `Install-BiosUpdate.ps1`, `Restore-Backup.ps1`, `Show-RestartNotice.ps1`, `Notify-User.ps1`), all of `library/` (`once`, `actions`, `scripts`, `logon`, `jobs`), and the BOM check of every non-ASCII script; not reached: the `lang/*.psd1` catalogs' texts (placeholder counts per language), the Pester tests themselves, and the agent's embedded `.ps1` files (`agent/internal/winagent/*.ps1`, read only where the payload depends on them).

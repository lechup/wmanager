# Two scripts of different groups can get the same checked copy's name: one runs twice, the other never

- Severity: minor
- Confidence: confirmed by reading (names worked out by hand; not run)
- Where: lib/Managed.ps1:745 (`Copy-WmCheckedScripts`), lib/Managed.ps1:983 (the event script's copy name, the same scheme); callers at lib/Managed.ps1:432, :787, :875, :1004

## What is wrong

```powershell
$name = ($s.Path -replace '^groups/', '') -replace '/', '-'
...
$dst = Join-Path $Dir $name
[IO.File]::WriteAllBytes($dst, $bytes)
$copies[$s.Path] = $dst
```

The path's `/` becomes `-`, but `-` is allowed in a group's name and in a file's name
(`Test-WmGroupName`: `^[A-Za-z0-9_-][A-Za-z0-9._-]*$`). So two different paths can give one name:

| path in the state | copy's name |
|---|---|
| `groups/office/logon/logon-drive.ps1` | `office-logon-logon-drive.ps1` |
| `groups/office-logon/logon/drive.ps1` | `office-logon-logon-drive.ps1` |

Both are written in the same loop; the second overwrites the first, and `$copies` maps both paths to the one file.

## How it fails

A computer is in the groups `office` and `office-logon` (or `site` and `site-startup`, `x` and `x-events`), each with
a script as above. At a sign-in (or start, or event) the copy holds the second script's bytes: it runs twice, once
under the first script's name in the log, and the first script never runs. Each copy was hash-checked when written,
so nothing unsigned runs; but which script ran is not what the log says. For event scripts, line 983's "old copy"
check reads the other script's `wmanager-event-gap` line.

## How to fix

Join with a character a name can't hold (the event tasks' names already do this with `+`, see
`Get-WmEventTaskName`), in both places:

```powershell
$name = ($s.Path -replace '^groups/', '') -replace '/', '+'
...
$old = Join-Path $script:WmEventsDir ('{0}+events+{1}.ps1' -f $parts[0], $parts[1])
```

Copies under the old names are removed by the existing clean-up (`-not $Keep`); for `state\user-run` (called with
`-Keep`) remove the old `*-*.ps1` names once at the scheduled update.

## How to test

Pester (tests/Managed.Tests.ps1): two scripts with the paths of the table, different content, hashes as the state
would give; after `Copy-WmCheckedScripts`, assert `$r.Copies` has two different files and each file's bytes are its
own script's.

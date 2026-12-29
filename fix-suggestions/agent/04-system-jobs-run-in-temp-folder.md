# A SYSTEM job's PowerShell runs with its working folder in the system's temp folder, which users can write to on older Windows

- Severity: important
- Confidence: plausible
- Where: agent/internal/winagent/jobs_windows.go:68 (`JobRunner.Run`); every signed job and action run as SYSTEM

## What is wrong
```go
cmd := exec.CommandContext(ctx, ps, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", script)
cmd.Dir = os.TempDir()
```

For the service (LocalSystem), `os.TempDir()` is what `GetTempPath2W` gives where Windows has it (`C:\Windows\SystemTemp`, SYSTEM's and the administrators' only) and else `GetTempPathW`: `C:\Windows\Temp`. `C:\Windows\Temp` lets `BUILTIN\Users` create files and folders in it (its default access list: traverse, create files, append). The working folder of a process is on Windows' search paths:

- a DLL loaded by name and not found in the program's folder or the system folders is looked for in the current directory before `PATH` (the standard search order, also with safe DLL search mode);
- `cmd.exe` (`cmd /c tool ...` in a script, a `.cmd` it calls) and `CreateProcess` with a bare name (`[Diagnostics.Process]::Start('tool.exe')`, many installers a job starts) look in the current directory before `PATH` or the system folders;
- relative paths in the script (`.\x`, `Import-Module .\m`, `Get-Content settings.ini`) read what a user put there.

The run as the user avoids exactly this on purpose (userjobs_windows.go:132, "not their %TEMP%"); the SYSTEM run, which matters more, doesn't.

## How it fails
On a Windows without `GetTempPath2` (Windows Server 2016/2019 and Windows 10 builds without the 2022 updates that brought it), a standard user puts `C:\Windows\Temp\ipconfig.exe` (or a DLL with the name of one some tool a job starts tries to load and doesn't find) and waits. The next signed job or action whose script runs `cmd /c ipconfig /all`, or starts a program that loads that DLL, runs the user's file as SYSTEM.

What I could not confirm: which Windows builds the company's computers run (on current Windows 10/11 the folder is `SystemTemp` and this is closed), and a concrete DLL that Windows PowerShell 5.1 itself looks for in the current directory (the path through a script's own commands needs no such DLL).

## How to fix
Give the SYSTEM run a working folder only SYSTEM and the administrators write, made by the agent: e.g. `<agent>\jobs\work` (inherits the agent folder's security), or Windows' system folder.

```go
work := filepath.Join(dir, "work")           // dir = <agent>\jobs
if err := os.MkdirAll(work, 0o700); err != nil { return nil, err }
cmd.Dir = work
```

Scripts that want a scratch folder still have `$env:TEMP`. While there: start `taskkill.exe` by its full path (`windows.GetSystemDirectory()`), as `schtasks()` does, instead of by `PATH` (jobs_windows.go:91, userjobs_windows.go:169).

## How to test
- Windows test of `JobRunner.Run` (CI's Windows runner): a script `(Get-Location).Path` as SYSTEM-run job; assert its output is under the agent's folder, and that the folder's access list passes `onlyAdminsMay`.
- A regression test with a file `whoami.cmd` planted in `os.TempDir()` and a job `cmd /c whoami`: the planted file's marker isn't in the output.

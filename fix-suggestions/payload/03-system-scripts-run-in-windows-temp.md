# Group scripts and jobs run as SYSTEM with a working folder every user can write to

- Severity: important
- Confidence: plausible (the working folder is confirmed; no program in the payload's own library was found that is started by a bare name through cmd.exe or CreateProcess, so the exploit needs a company's script or an installer it starts)
- Where: lib/Managed.ps1:241 (`Invoke-WmScriptProcess`); the agent does the same for signed jobs and actions (agent/internal/winagent/jobs_windows.go:68, `cmd.Dir = os.TempDir()`, outside the payload)

## What is wrong

```powershell
$psi.WorkingDirectory = [IO.Path]::GetTempPath()
```

For SYSTEM this is `C:\Windows\Temp`, where `BUILTIN\Users` may create files (Windows' default ACL). The comment
explains why it isn't the group's folder (a program left running would block replacing `state\managed`), which is a
good reason, but the folder chosen instead is one standard users can plant files in.

Windows PowerShell itself doesn't look for commands in the working folder, but much of what a script starts does:
- `cmd.exe` (a `cmd /c ...` line, any `.cmd`/`.bat` an installer brings) looks in the current folder first;
- `CreateProcess` with a bare name (`reg`, `net`, `sc`, `powershell` started by an installer or a tool) looks in the
  program's folder, then the current folder, and only then in System32;
- a DLL a program doesn't find in its own folder or System32 is looked for in the current folder before PATH.

## How it fails

A standard user creates `C:\Windows\Temp\net.exe` (or `reg.exe`, `sc.exe`, a DLL name a common installer probes).
A company's group script later runs `cmd /c net use ...`, or starts a vendor's installer that itself runs
`net.exe` by name: the user's file runs as SYSTEM.

## How to fix

Use a working folder only SYSTEM and administrators can write, outside `state\managed`: for example
`state\work` (created by `Initialize-WmRoot` with `Set-WmExplicitAcl`, emptied at each scheduled update), or simply
`$env:SystemRoot\System32`.

```powershell
$psi.WorkingDirectory = $script:WmWorkDir    # SYSTEM/administrators only; not state\managed, so nothing blocks its replacement
```

The agent's `cmd.Dir = os.TempDir()` for jobs and actions should get the same folder (the agent's reviewer's area;
named here because it is the same decision).

## How to test

Pester (tests/Managed.Tests.ps1): run a one-line script through `Invoke-WmScriptProcess` that prints
`(Get-Location).Path`; assert it is not `[IO.Path]::GetTempPath()` and, on Windows, that its ACL has no allow entry
for `S-1-5-32-545` or `S-1-5-11` with write rights.

# The process started in a person's session inherits every inheritable handle of the SYSTEM process

- Severity: minor
- Confidence: plausible (the call is confirmed; which other inheritable handles the SYSTEM process holds at that moment was not established: its own pipes and NUL are, by design)
- Where: lib/UserSession.ps1:251-273 (`Wmanager.UserSession.Run`: `CreateProcessAsUser(..., true, ...)` with a plain `STARTUPINFO`)

## What is wrong

```csharp
sa.bInheritHandle = true;
CreatePipe(out outRead, out outWrite, ref sa, 0) ...
if (!CreateProcessAsUser(token, null, new StringBuilder(commandLine), IntPtr.Zero, IntPtr.Zero, true,
        CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW, newBlock, ..., ref si, out pi))
```

`bInheritHandles = true` without a `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` gives the user's process a copy of every
handle of the SYSTEM PowerShell process that is marked inheritable, not only the three it is meant to get. The
agent's own version of this (agent/internal/winagent/userjobs_windows.go, `StartupInfoEx` with an attribute list)
restricts it, and docs/agent.md says so: "the writing end of its output's pipe the only handle it inherits".

What can be inheritable in the payload's process: its own standard handles when its parent gave it pipes (a payload
script the agent starts with its output piped, e.g. an action that ends up running user scripts; a test harness),
and anything a loaded module or `Add-Type` code opened as inheritable. A handle of SYSTEM's in a user's process is
usable by that user with the access it was opened with.

## How it fails

`Invoke-Jobs.ps1` is started with its stdout piped to a SYSTEM reader; it runs a run-as-user job. The user's
PowerShell holds SYSTEM's stdout pipe: it can write lines into the SYSTEM run's output (read into the log as the
payload's), and by leaving a child running it keeps the pipe open after the payload exits, so the reader waits for
its own limit.

## How to fix

Pass only the three handles, as the agent does: `STARTUPINFOEX` with `InitializeProcThreadAttributeList` /
`UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, { input, outWrite, errWrite })`, and
`EXTENDED_STARTUPINFO_PRESENT` in the creation flags. Keep `bInheritHandles = true` (the list needs it).

## How to test

Windows-only Pester test (or the stage-8 VM test): before `Invoke-WmUserScript`, open a file in the calling process
with an inheritable handle (`CreateFile` with `bInheritHandle = true` through `Add-Type`), keep it open; let the
user's script sleep; from the test try to delete or rename the file's folder entry opened without `FILE_SHARE_DELETE`
after closing the handle in the parent: it must succeed (the child holds no copy). With the present code it fails
with a sharing violation while the child runs.

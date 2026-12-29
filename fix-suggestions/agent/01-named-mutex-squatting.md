# Any local user can hold the agent's `Global\wmanager-*` mutexes and stop states from being applied and restarts from happening

- Severity: important
- Confidence: confirmed
- Where: agent/internal/winagent/lock_windows.go:14,32,44,54-82 (`namedLock`); agent/internal/winagent/restart_windows.go:60-83 (`PayloadRunning`); used by agent/internal/agent/copy.go:122-128 (`Apply`'s `SwapLock`), agent/internal/winagent/service_windows.go:406 (`Restarter.Busy`), `BIOSLock`, `BIOSUpdateLock`, `WaitPayload` (uninstall). The payload takes the same mutex the same way (lib/Common.ps1:20,452 `Enter-WmLock`).

## What is wrong
The locks are named kernel mutexes in the `Global\` namespace, created or opened by name with default security and no check of who made the object:

```go
const RunMutex = `Global\wmanager-run`
...
h, err := windows.CreateMutex(nil, false, name)   // opens the one there, whoever made it
...
switch ev, err := windows.WaitForSingleObject(h, uint32(wait.Milliseconds())); {
...
default:
    return nil, busy
```

```go
h, err := windows.OpenMutex(windows.SYNCHRONIZE|windows.MUTEX_MODIFY_STATE, false, name)
if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) { return false }
if err != nil { return true }                    // "counts as held"
```

A mutex lives only while a handle to it is open: between two runs of the payload and the agent nobody holds `Global\wmanager-run`, so the name is free. Creating a mutex (unlike a section or a symbolic link) under `Global\` needs no privilege: any signed-in standard user, from any session, can create `Global\wmanager-run` first, with any DACL, and keep it owned for as long as their process lives. The agent then either waits on the user's object (`WAIT_TIMEOUT` -> `ErrRunning`) or can't open it (`ERROR_ACCESS_DENIED` -> `CreateMutex` returns 0 -> error; `PayloadRunning` returns true). Nothing tells an object made by SYSTEM from one made by a user.

## How it fails
A standard user runs, at each sign-in (one line of PowerShell: `$m = New-Object Threading.Mutex($true,'Global\wmanager-run'); Start-Sleep 999999`):

- `Agent.Apply` reaches `a.SwapLock()`, waits `SwapWait` (2 minutes) and fails with "a run of wmanager's scripts holds the lock", every time: no newer signed state is ever applied on this computer (the verified copy stays the old one: group changes, removed rights, package lists, settings, a new wmanager version's payload).
- `Restarter.Busy` (`PayloadRunning() || ...`) is true for ever: every branch of `Restarter.Step` that restarts is behind `r.busy()`, also past the deadline, so the computer never restarts in its maintenance window (updates pending for ever), and a BIOS update's restart never comes.
- The payload's own runs (`Enter-WmLock`) don't start either, and `wmanager-agent uninstall` waits its 2 minutes and reports a failure.
- The same with `Global\wmanager-bios-password` (the BIOS password can't be changed or told: `ErrBIOSBusy`, exit 75 for ever) and `Global\wmanager-bios-update`.

The server sees a computer that holds the new state (`serial`) but never applies it (`applied_serial`), with nothing in the agent's log but "couldn't apply the state held". A managed user can so keep themselves out of whatever the company signs next.

## How to fix
Don't lock on a name anyone can take. Either:

1. A lock file in a folder only SYSTEM and the administrators write: e.g. `C:\ProgramData\wmanager\state\agent\run.lock` (or, as the payload's runs as the signed-in user must not take it, a file in `state\`), opened with `CreateFile(..., dwShareMode = 0, OPEN_ALWAYS)` (Go: `windows.CreateFile` with share mode 0; PowerShell: `[IO.File]::Open($p,'OpenOrCreate','ReadWrite','None')`), retried until the wait is over. Holding the handle is holding the lock; the process's end frees it. `PayloadRunning` tries to open it and closes it at once. Change `namedLock`, `PayloadRunning` and `Enter-WmLock`/`Exit-WmLock` together (the payload is another reviewer's area; the lock is shared, so both sides change in one PR).
2. Or keep a mutex, but in a private namespace only SYSTEM and the administrators can open (`CreateBoundaryDescriptor` + `AddSIDToBoundaryDescriptor` for S-1-5-18 and S-1-5-32-544, `CreatePrivateNamespace`/`OpenPrivateNamespace`), created with an explicit security descriptor (`D:P(A;;GA;;;SY)(A;;GA;;;BA)`). Harder from PowerShell, so 1 is simpler.

Whichever is chosen, a lock object that isn't SYSTEM's or the administrators' must never be read as "the payload runs".

## How to test
- Windows integration test (CI's Windows runner): as a non-elevated user (or a process with a restricted token made in the test) create and own `Global\wmanager-run`; assert `winagent.RunLock()` still succeeds within its wait and `winagent.PayloadRunning()` is false. Today both fail.
- Unit test of the new lock: two goroutines/processes, the second gets `ErrRunning` while the first holds it and succeeds after its release; a holder that exits frees it.
- Pester: `Enter-WmLock` and the agent's `RunLock` exclude each other (one held, the other times out).

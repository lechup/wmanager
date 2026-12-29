# The agent's update is rolled back, and its version never tried again, when the computer was off or asleep over the 10-minute deadline

- Severity: minor
- Confidence: plausible
- Where: agent/internal/winagent/update_windows.go:109,124 (`scheduleRollback`: time trigger and boot trigger), :317-357 (`UpdateCheck`); agent/internal/agent/update.go:22,95 (`CheckWithin`, `Deadline`); agent/internal/winagent/service_windows.go:157 (restart after one minute)

## What is wrong
The deadline is a wall-clock time written when the program is swapped (`Deadline: now.Add(CheckWithin)`), and the task's check is only:

```go
if time.Now().Before(u.Deadline) {
    return nil // too early (a start of the computer): the time's trigger comes
}
... stop(s); putBack(); u.State = UpdateFailed, "the new agent didn't pass its check within 10m0s"
```

But the new program isn't started when the swap is done: the service ends and Windows starts it again a minute later (`RecoveryAction{Delay: time.Minute}`), and its check (`checkNew`) runs PowerShell for up to 3 minutes. Time the computer spends off or asleep counts against the 10 minutes, and the task runs "at a start of the computer" and "as soon as possible after a start missed" (`BootTrigger`, `StartWhenAvailable`), which is the same moment the service starts.

## How it fails
1. The agent swaps in the new program and ends (update.json: trying, deadline in 10 minutes).
2. Within the next minute or so, before the new program has passed its check, the computer is shut down, loses power, or goes to sleep (a laptop's lid), and comes back more than 10 minutes later.
3. At the start (or wake) the rollback task runs the old program's `update-check`. The deadline is past, the record still says "trying": it puts the old program back and writes "failed". When the task comes before the service has started (after sleep the service is still waiting for its restart; at a boot the two race), the new program never ran at all.
4. `prepareSelfUpdate` then finds `u.To == want && u.State != UpdatePassed` and never tries this version again "until the state names another": the computer stays on the old agent, with a failure in the panel that says the new agent didn't pass a check it never ran.

Not confirmed: the order in which Windows starts the task and the service after a boot (a race either way; when the new service runs first and the task stops it mid-check, the result is the same).

## How to fix
Count the deadline from when the new program could run, not from the swap:

- In `UpdateCheck`, when the deadline is past and the computer started (or woke) after `u.At` (compare `BootedAt()`, or note "seen late": `time.Now().Sub(u.Deadline) > 2*time.Minute`), don't roll back yet: write a new deadline `now + CheckWithin` into update.json (once: a field `Extended`), make sure the service is started (`s.Start()` when it is stopped), wait for it (sleep and read the record again, within the task's 30-minute limit) and roll back only when the record is still "trying" then.
- Or have the new program write `Started` into the record as its first step and count `CheckWithin` from there; the task rolls back when `Started` is zero only after it has itself started the service and waited `CheckWithin`.

## How to test
Unit test of the decision (pull it out of `UpdateCheck` into a pure function of the record, now, the boot time and the service's state): a record "trying" whose deadline passed while the computer was off gives "extend and wait", not "roll back"; the same record seen again after the extended deadline gives "roll back". The VM test (stage 8) can add: swap, shut the VM down at once, start it 15 minutes later by its clock, assert the new version passes.

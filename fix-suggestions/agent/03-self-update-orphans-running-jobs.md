# The agent's own update ends the agent without ending the jobs running: they go on unwatched and are told "cut short"

- Severity: important
- Confidence: confirmed
- Where: agent/internal/agent/agent.go:626-627,681-686 (`Run`); agent/internal/agent/update.go:63-105 (`prepareSelfUpdate`); agent/internal/winagent/service_windows.go:438-442 (`Execute`, `case <-done`); agent/internal/winagent/jobs_windows.go:87-92 and userjobs_windows.go:167-176 (the only places a job's process is ended)

## What is wrong
docs/agent.md ("Single jobs") says: "The agent stopping (the computer shutting down, the agent stopped or updated) ends the jobs running and waits 20 seconds for them to tell it". That holds for a stop (the service's handler cancels the context). For an update nothing ends them:

```go
if a.biosFlash.TryLock() { // not while a BIOS update installs
    if a.prepareSelfUpdate(ctx) {
        return ErrUpdated
    }
    a.biosFlash.Unlock()
}
```

`prepareSelfUpdate` looks only at the BIOS install's lock, not at `JobsRunning()` or the networks' work. `Run` returns `ErrUpdated` with `ctx` not cancelled; its deferred `waitJobs(StopJobsWait)` only waits 20 seconds for the jobs to end by themselves. The service then returns at once:

```go
case <-done:
    if errors.Is(runErr, agent.ErrUpdated) {
        log.Info("the agent's program is replaced: Windows starts the service again")
        return true, 5
```

The context is cancelled only by `Execute`'s `defer cancel()`, as the process exits: `exec.Cmd`'s `Cancel` (`taskkill /T /F`) and `runAsUser`'s `taskkill` are goroutines that don't get to run. Windows doesn't end a process's children with it, and the jobs' `powershell.exe` are in no job object.

## How it fails
An administrator signs a state that names a new wmanager version while a signed job (limit: up to 24 hours) or an action approved in advance runs on the computer (or signs both together: a job and the new version).

1. The agent takes the state, fetches the new `wmanager-agent.exe`, swaps it in and ends after at most 20 seconds.
2. The job's `powershell.exe` (SYSTEM, or in the person's session) keeps running. Its time limit is gone (nobody will `taskkill` it), a signed `stop` can't end it (the new agent has no `cancels` entry for it and only "keeps" the stop), its output goes to a pipe nobody reads (lost; the script may fail on its next write, half done, or go on).
3. A minute later the new agent starts, finds the id in `jobs.json`'s `running` and tells the server "failed: the agent stopped while it ran ...: it was cut short", while the script may still be running and changing the computer. The job's script file (`state\agent\jobs\<id>.ps1`) and, for an action, its `action-files\action-<id>.zip` are left behind (the `defer os.Remove` never ran). The restart in the window no longer waits for it either (`JobsRunning()` of the new agent is false).

## How to fix
Two parts, both in package agent:

1. Don't start the update while something runs: in `Run`, before `prepareSelfUpdate`, skip the round when `a.JobsRunning()` or the networks' work runs (`a.work.running != ""`), as the restart does (`Busy`). Jobs waiting for their time or for a sign-in don't count (they aren't written down yet).
2. Close the window between that check and the exit (a timer may start a job meanwhile), and keep the documented behaviour for the case that is left: give `Run` a context of its own for the jobs (`jctx, stopJobs := context.WithCancel(ctx)` passed to `Step`'s `takeJobs`/`takeActions`/`takeWork` and the timers), and on a successful `SelfUpdate` call `stopJobs()` before `return ErrUpdated`, so that the deferred `waitJobs`/`waitWork` wait for runs that are being ended and tell it ("failed", saying the agent was updated). `startJob`'s goroutine already ends a job waiting for a slot when its context ends.

```go
if !a.JobsRunning() && !a.workRunning() && a.biosFlash.TryLock() {
    if a.prepareSelfUpdate(ctx) {
        stopJobs() // any started since: ended and told, as at a stop
        return ErrUpdated
    }
    a.biosFlash.Unlock()
}
```

## How to test
In agent/internal/agent (update_test.go), with a fake `Runner` that blocks until its context ends and a `SelfUpdate` that records its call:
- a state naming another agent while a job runs: `SelfUpdate` isn't called until the job ended; then it is.
- a job started between the check and `SelfUpdate`'s return (start it from the fake `SelfUpdate`): `Run` returns `ErrUpdated` only after the Runner saw its context cancelled, and the test server got the run's end as "failed".

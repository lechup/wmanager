# A security-events send the server refuses for good (400/413) is given again for ever, and no event is read meanwhile

- Severity: important
- Confidence: confirmed
- Where: agent/internal/agent/events.go:94-118 (`shipEvents`), with the checks in internal/agentproto/events.go:119-146 (`CheckEvent`) and server/internal/events/events.go:49-66 (`Take`), server/internal/agentapi/events.go:38,60-75

## What is wrong
A send is kept in `events.json` before it is given, and given again "as it was" until the server takes it. Any error leaves it pending:

```go
if kept.Pending == nil {
    p, ok := a.readEvents(ctx, &kept, now)   // the logs are read only when nothing is pending
    ...
}
p := kept.Pending
n, _, err := a.Client.SendEvents(sctx, p.Send, p.Events, p.Dropped, p.Lost)
if err != nil {
    a.Log.Warn("couldn't give the server the security events; again at the next round", "err", err)
    return
}
```

Unlike `shipLogs`, `shipReport`, `shipWireGuard` and `shipBitLocker`, there is no case for an answer that will never change (`400`, `413`). The server refuses the whole send with 400 when one event fails `agentproto.CheckEvent(e, serverNow)` (events.go `Take`), when `len(lost) > len(EventLogs)`, when a dropped count is over 1,000,000, or when the body has more than `MaxEventTokens` tokens; and with the body limit's status when it is over `MaxEventsBody` (1 MiB). The agent checked each event with `CheckEvent(e, now)` too, but with its own clock at the time of the read, which is not the server's clock at the time of the (re)send. The bookmarks move only when a send is taken, and `readEvents` isn't called while one is pending, so the refused send sits at the head for ever.

## How it fails
A computer whose clock is wrong when the logs are read, then put right:

1. A PC with a dead CMOS battery starts with its clock years back (the BIOS's date). Windows logs events (a service installed, sign-ins), stamped with that clock. The agent starts, `eventsAt` is zero, so it reads the logs at once: `CheckEvent(e, now)` passes (`now` is the same wrong clock), the send is written as pending. The send itself fails (the request's signature is more than 5 minutes off: 401).
2. Windows' time service sets the clock. The agent gives the pending send again: the server's `CheckEvent` says `its time ...` (before `now - MaxEventsBehind`, 365 days) and answers 400.
3. Every minute from then on: the same send, the same 400, a warning in the log. No event of this computer reaches the server again: failed sign-ins, new administrators, cleared logs, Defender's detections, and the agent's own refusals of statements (they go in the same sends). The Windows logs roll over meanwhile; those events are lost without a `lost` stretch being told. It lasts until `events.json` is removed by hand.

The same with a clock that was ahead (the events are "ahead" of the server by more than `MaxEventsAhead`, 10 minutes, for as long as the clock was ahead: hours or years), with a server older than the agent (a kind or field the server doesn't know yet: stuck until the server is updated), and with a send over the server's body size (500 events with long fields).

## How to fix
In `shipEvents`, treat a refusal for good as the other `ship*` functions do, and make a send given again fit the present:

- Before each give of a pending send (not only when it is made), check its events again with `agentproto.CheckEvent(e, now)`; move those that fail from `p.Events` to `p.Dropped[e.Kind]++` and write the file (the send's id may stay: the server has not taken it).
- On `client.Status(err) == http.StatusBadRequest || == http.StatusRequestEntityTooLarge`: log an error once, count the send's events as dropped by kind (carry `Dropped` into the next send, capped), move `kept.Bookmarks`/`kept.Epochs` to the pending's, call `a.refusedGiven(p.Refused, p.RefusedDropped)`, set `kept.Pending = nil`, write the file. The next round reads the logs again from the new bookmarks.

Sketch:

```go
switch st := client.Status(err); {
case err == nil:
    ...
case st == http.StatusBadRequest || st == http.StatusRequestEntityTooLarge:
    a.Log.Error("a send of security events the server won't take: dropped", "events", len(p.Events), "why", err.Error())
    kept.Carry = addCounts(kept.Carry, countByKind(p.Events), p.Dropped) // told as dropped with the next send
    kept.Bookmarks, kept.Epochs, kept.Pending = p.Bookmarks, p.Epochs, nil
    a.refusedGiven(p.Refused, p.RefusedDropped)
    write(a.Dir, EventsFile, &kept)
default:
    // out of reach, 401, 429, 5xx: again at the next round, as now
}
```

## How to test
In agent/internal/agent (events_test.go), with the test server:
- The server answers 400 to `events`: after one `shipEvents` the file has no `pending`, the bookmarks are the read's, and a second `shipEvents` (clock advanced by `EventsEvery`) calls `ReadEvents` again. Today `ReadEvents` is never called again.
- A pending send written with events stamped two years before the agent's clock now: `shipEvents` gives a send without them and with their kinds counted in `dropped`.
- 401, 429, 500 and an unreachable server keep the pending send with its id (as today).

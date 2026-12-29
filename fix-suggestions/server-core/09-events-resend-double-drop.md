# Security events dropped over the hourly limit are counted again each time the same send is repeated

- Severity: minor
- Confidence: confirmed by reading
- Where: server/internal/events/events.go:83-93 (the over-limit branch of `Take`), against its own comment at :38-41 ("A send given again (its answer lost) adds no count")

## What is wrong

`Take` knows a repeated send (`again := tag.RowsAffected() == 0`) and uses it for the computer's own `dropped` counts and the lost stretches, but not for the events the server itself drops over `MaxEventsHour`:

```go
if room == 0 {
    // Over the limit: counted unless the server has it already (a send given again)
    err := tx.QueryRow(ctx, `SELECT 1 FROM security_events WHERE computer_id = $1 AND log = $2 AND record = $3`, ...).Scan(&one)
    if errors.Is(err, pgx.ErrNoRows) {
        out.Dropped[e.Kind]++
```

The lookup tells a repeated event only when it was stored. An event dropped at the first giving was never stored, so on the repeat it is "new" again and counted again.

## How it fails

A computer under a failed-sign-in flood is over the hour's limit. It sends 500 events with send id X; the server drops and counts 500; the answer is lost (a timeout). The agent gives X again, perhaps several times: each adds 500 to `security_event_drops.count` for that hour. The administrators' "events dropped" alert and the events page show two or three times the true number, on exactly the computer someone is looking at because it is under attack.

## How to fix

In the `room == 0` branch count only when `!again`:

```go
if room == 0 {
    if !again { /* the lookup as now, then */ out.Dropped[e.Kind]++ }
    continue
}
```

(the lookup stays for a first send that carries records the server already has from another send). A repeat whose first giving had room for part of the events stays right: those are found stored.

## How to test

In events' tests: fill the computer's last hour to `agentproto.MaxEventsHour`; `Take` send X with N new events → drops N; `Take` X again with the same events → the stored count for the hour is still N and `Taken.Dropped` is empty.

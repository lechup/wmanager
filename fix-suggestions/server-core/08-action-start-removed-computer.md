# Starting an action on a computer removed from the server succeeds and starts nothing

- Severity: minor
- Confidence: confirmed
- Where: server/internal/statements/actions.go:147-170 (`StartActionBy`, the loop over `computers`); reached from the panel and from `POST /api/v1/actions/{action}/start` (server/internal/apiv1/writes.go, `startAction`)

## What is wrong

`StartActionBy` checks each computer against the newest signed state (`st.Computers`), then reads its row, ignoring that there may be none, and inserts the run with an `INSERT ... SELECT` from that same row:

```go
if err := tx.QueryRow(ctx, `SELECT lost IS NOT NULL FROM computers WHERE company_id = $1 AND id = $2 FOR UPDATE`, companyID, c).
    Scan(&lost); err != nil && !errors.Is(err, pgx.ErrNoRows) {
    return err
}
...
if _, err := tx.Exec(ctx, `INSERT INTO action_runs (...)
                           SELECT $1, $2, id, $3, $4, ... FROM computers
                           WHERE company_id = $1 AND id = $9`, ...); err != nil {
```

A computer removed in the panel (`computers.Remove`) stays in the signed state until an administrator signs the next one. For such a computer the first query finds no row (taken as "not lost"), the insert selects nothing and adds no run, and neither is noticed: the function goes on, writes `action.started` to the audit log with `"computers": len(computers)` and returns a run id.

`StartWake` (wake.go) handles the same case explicitly (`ErrNotWakeTarget // (removed since the state was signed)`); this path doesn't.

## How it fails

An administrator removes computer X; the state still lists it. An API token (or a person in the panel) starts action `restart` on `[X]`: the API answers `201 {"id": "..."}`, the audit log says the action was started on 1 computer, and `GET /api/v1/action-runs` never shows a run of that id. With `[X, Y]` the run exists for Y only while the audit entry says 2. An integration that waits for the run's end waits for ever; the audit log records something that didn't happen.

## How to fix

In the loop of `StartActionBy`, refuse a computer that has no row:

```go
err := tx.QueryRow(ctx, `SELECT lost IS NOT NULL FROM computers WHERE company_id = $1 AND id = $2 FOR UPDATE`, companyID, c).Scan(&lost)
if errors.Is(err, pgx.ErrNoRows) {
    return ErrNotForThem // removed since the state was signed
} else if err != nil {
    return err
}
```

and, as a second barrier, check the insert's `RowsAffected() == 1` (an error otherwise). The API already answers `ErrNotForThem` with 403 "no computers, or one outside the token's units or the action's groups"; consider a message of its own for a removed computer.

## How to test

In server/internal/statements' tests of `StartAction`: sign a state listing computers X and Y with an action for their group, remove X with `computers.Remove`, call `StartAction` for `[X]` and for `[X, Y]`; assert `ErrNotForThem` both times, no row in `action_runs`, and no `action.started` entry in the company's audit chain. The same through `POST /api/v1/actions/{action}/start` in apiv1's tests: 403, not 201.

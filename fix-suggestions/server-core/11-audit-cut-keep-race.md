# An audit cut can be judged by another period than the one it was made with (a state taken at the same moment): a lasting false "broken"

- Severity: minor
- Confidence: plausible (read, not run: the window is the length of one `SubmitState` transaction, once a day per company; I did not confirm that nothing else serializes the two)
- Where: server/internal/retention/keeper.go:240-246 (the cut), server/internal/retention/retention.go:450 (`keepAt`), :478 (`CutKeep`); server/internal/statements/statements.go (`SubmitState`: `statements.created_at` is `DEFAULT now()`, the transaction's start, migrations/00005_statements.sql); `cut_at` is `clock_timestamp()` (migrations/00039_audit_cut.sql)

## What is wrong

The Keeper cuts a company's chain by the period of the newest state it can see:

```go
keep, err := AuditKeep(ctx, tx, companyID)          // newest committed state, now
_, n, err := audit.Cut(ctx, tx, audit.CompanyChain(companyID), companyID, keep)
```

Later, whoever checks the chain (`audit.Judge` through `CutKeep`) asks which period was in force at the cut by the states' `created_at`:

```go
keep, err = keepAt(ctx, tx, company, &a.At)         // ... AND created_at <= $2 ORDER BY admins DESC, serial DESC LIMIT 1
```

`created_at` is the start of the transaction that took the state, not its commit. A state whose transaction began before the cut and committed after the Keeper read `AuditKeep` was invisible to the Keeper but has `created_at <= cut_at`: the cut was made with the old period and is judged by the new one. The anchor itself keeps the period used (`audit_anchors.keep_days`, read into `Anchor.Keep`), but for a company's chain `CutKeep` ignores it.

## How it fails

A company's state says `audit_keep: 730`. At the Keeper's daily run an administrator's `wmanager-sign` submits a state with `audit_keep: 0` (keep whole) or 1825; its transaction starts, the Keeper reads 730 and cuts, the submit commits. From then on `CutKeep` returns 0 (or 1825) for that anchor, and `Judge` says the chain was cut while it was to be kept whole (or more than its period allowed): `wmanager-server audit verify`, the panel's audit page and wmanager-sign report a broken audit log. With the period now 0 no later cut replaces the anchor, so the false alarm stays for good, and a real break can no longer be told from it.

## How to fix

Either of:

- In `CutKeep`, judge a company's cut by what the anchor says was used when the two differ in the safe direction: `if a.Keep > 0 && (keep == 0 || keep > a.Keep) { check whether the state keepAt found was created within, say, a minute before a.At; if so use a.Keep }`; simpler and exact: store with the anchor the hash/serial of the state the period came from (a column in `audit_anchors`, written by `audit.Cut`'s caller), and have `CutKeep` read the period from that state instead of searching by time.
- Or serialize: take the company's row (`SELECT 1 FROM companies WHERE id = $1 FOR NO KEY UPDATE`, as `SubmitState` does first) in the Keeper's cut transaction before `AuditKeep` is read. Then a submit under way finishes first and is seen, or starts after the cut and has a later `created_at`.

The second is two lines and matches the lock every statement's submit already takes.

## How to test

In server/internal/retention's tests (they have a real database): open a transaction, insert a state with `audit_keep` 0 as `SubmitState` would without committing; in another connection run the Keeper's cut for the company with entries older than 730 days; commit the first; then `CutKeep` + `audit.Judge` on the chain with a head seen before the cut must not return `ErrBroken`. With the lock fix the Keeper's transaction instead waits for the submit (assert the cut didn't happen until the commit, and then used the new period).

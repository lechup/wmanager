# A computer can append to its company's audit log without limit by alternating two steps of a mark

- Severity: minor
- Confidence: confirmed
- Where: server/internal/statements/marks.go:270 (`ReportMarkStep`), called from server/internal/agentapi/marks.go:22 (`POST mark-step`)

## What is wrong

A step report goes to the audit log unless it repeats the one kept last:

```go
if lastStep != nil && *lastStep == step && bytes.Equal(lastMark, mark[:]) && lastAt != nil && now.Sub(*lastAt) < MarkStepAgain {
    return nil
}
_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "computer:"+computerID, "lost.step", ...)
```

Only the last step is remembered (`computers.mark_step`), so a report of another step of `MarkSteps`, or of another of the computer's marks, is always "new": `locking`, `locked`, `locking`, `locked`, ... each appends an entry. The only preconditions are a valid request signature and the hash of any mark ever signed for that computer (`computer_marks` keeps them all, also after a "found"). Nothing else limits `POST mark-step` (no slot, no rate), and each entry carries up to 1000 characters of the computer's own text (`detail`).

The audit log is append-only (the runtime role can't delete from it; only the retention cut after at least two years removes entries), every entry is hashed into the chain and passed to the company's receivers. The sign-in code says for the same reason that failed passwords must not go there ("a flood of guesses mustn't fill it", auth.go:19-22).

## How it fails

A computer that was once marked lost and later found is taken over (or its user has local administrator rights and the agent's key). It sends `POST mark-step` alternating `{"step":"locking"}` and `{"step":"locked"}` with a 1000-character detail, a few hundred times a second. Each request appends an audit entry of about 1.3 KB to the company's chain and is sent to each of its receivers that takes audit entries: tens of GB a day in a table that can't be cleaned, the company's audit page and its export drown in `lost.step`, the receivers (webhook, syslog, OTLP) are flooded, and every legitimate `audit.Append` of that company waits on the chain's head lock behind them.

## How to fix

In `ReportMarkStep`, bound what one computer can add, independent of the order of the steps:

- remember when each (mark, step) was last written to the audit log, not only the last one: e.g. a column `mark_steps_logged jsonb` on `computers` (`{"<mark hex>:<step>": "<time>"}`, at most `len(MarkSteps)` keys for the newest mark; reset when the mark changes), and append only when that pair wasn't logged within `MarkStepAgain`;
- accept reports only for the computer's newest mark (`ORDER BY signed_at DESC LIMIT 1`), as an agent only acts on that one; an older mark's hash answers `ErrMarkStep`;
- keep updating `mark_step`, `mark_step_at`, `mark_step_detail` for the panel as today (that row is overwritten, not appended).

With that a computer adds at most `len(MarkSteps)` entries an hour.

## How to test

A test in server/internal/statements (as the existing ones of `ReportMarkStep`): sign a lost mark for a computer, call `ReportMarkStep` 100 times alternating `locking` and `locked` within one hour of the injected clock, and assert the company's chain got exactly 2 `lost.step` entries (today: 100); advance the clock past `MarkStepAgain` and assert one more of each is taken. A second test: a report naming an older mark of the computer after a newer one was signed is refused with `ErrMarkStep`.

# The company's page and the owner's page read (and re-hash) the whole audit chain on every view

- Severity: important
- Confidence: plausible (the code path is confirmed; how fast a chain grows in production was not measured)
- Where: server/internal/web/web.go:1145-1161 (companyPage), :1330 (auditExport), :1378 (adminPage); server/internal/audit/audit.go:208 (readTx has no LIMIT)

## What is wrong
`companyPage` shows the newest 100 entries of the company's audit log, but to do so it loads and verifies the entire
chain into memory:

```go
head, anchor, recs, err := audit.Check(r.Context(), s.Store, who, audit.CompanyChain(c.ID), nil)
...
p.Anchor, p.Total = anchor, len(recs)
for i := len(recs) - 1; i >= 0 && len(p.Entries) < 100; i-- {
    p.Entries = append(p.Entries, recs[i])
}
```

`adminPage` does the same with `audit.ReadUnchecked(..., audit.ServerChain)` for 50 entries. `audit.readTx` selects
every row of the chain (`SELECT seq, entry, hash FROM audit_log WHERE chain = $1 ...`, no limit). A chain is kept for
at least 730 days (`verify.MinAuditKeep`), by default for ever.

`/c/{company}` is the landing page of a company for every member, persons too, and it is where many forms render
their answer (`companyPage` is called by `newToken`, `installer`, `saveLoki`, ...).

## How it fails
Cost and memory per page view grow linearly with the chain, without bound. The chain is not only written by people:
each change made with an API token is an entry (docs/server.md "API tokens"), and a token may make 600 requests a
minute. A script that keeps the equipment records in step through the API (or a company's administrator who wants to
hurt a shared server) adds hundreds of thousands of entries; from then on every view of that company's page reads
them all into memory and SHA-256s each, in one request, and several members' page views (or the auto-refreshing tabs)
run in parallel. On a shared server this is memory and CPU taken from every other company; for the company itself the
page gets slower each month until it times out at the 90 s `WriteTimeout`.

## How to fix
- For the page, read only what is shown: add `audit.Tail(ctx, s, who, chain, n)` (`ORDER BY seq DESC LIMIT n`) and a
  `count(*)`/`max(seq)` for `Total`, and use it in `companyPage` and `adminPage`.
- Keep the integrity check, but not per view: either verify incrementally (keep the last verified `seq:hash` per chain
  in memory or in a table and check only the entries after it, re-checking from the start on a schedule), or run the
  full `audit.Check` in a background loop and show its last result and time on the page ("checked at ...").
- `auditExport` should stream rows to the response instead of building `recs` and a `bytes.Buffer`.

## How to test
- Unit test for `audit.Tail`: a chain of 1,000 entries, `Tail(…, 100)` returns the newest 100 in order and the total.
- A web test that fills a company chain with e.g. 50,000 entries directly in the database and asserts that
  `GET /c/{company}` issues no query returning more than a bounded number of `audit_log` rows (count rows through a
  pgx tracer in the test store), and that a chain broken at an old entry is still reported as broken within the
  check's schedule.

# A stored inventory can grow far past the report's size limit through the parts a report says it couldn't read

- Severity: minor
- Confidence: confirmed by reading (not run)
- Where: server/internal/inventory/inventory.go:245-247 (the restore loop), :365 (`restore`), :86 (the only size check, on the report as given), :47/:122 (`maxErrors` 200), :308 (the INSERT of `canon(g.Inventory)`)

## What is wrong

A report may name up to 200 parts it couldn't read; for each, the server copies what it had of that part into the new report:

```go
for part := range g.Errors {
    restore(old, g.Inventory, strings.Split(part, "/"))
}
```

`MaxSize` (and the token/depth limits) are checked in `Parse`, on the report's own bytes only. Nothing measures the inventory after the parts are restored, and what is stored then is the next report's `old`.

## How it fails

A computer whose key an attacker holds (or a broken agent) sends report 1 with a section `s1` close to `MaxSize`; report 2 with a new section `s2` of the same size and `errors: {"s1": "x"}`; report 3 with `s3` and errors naming `s1`, `s2`; and so on. Every report passes `Parse`; after 200 of them the row in `inventories` holds 200 sections, about 200 × `MaxSize`. Each later `Take` of that computer unmarshals the whole of it and diffs it leaf by leaf, each view of the computer's inventory page (`inventory.Of`) reads it, and lists that read `inventory->…` detoast it; a few such computers of one company make its panel pages and the Keeper's work on that table slow for everyone, and the jsonb value nears PostgreSQL's limits.

## How to fix

After the restore loop compute `stored := canon(g.Inventory)` once and use it for the INSERT; when `len(stored) > MaxSize` (and likewise more than `maxTokens` leaves, which the diff's `leaves` already walks), don't keep the restores: either refuse the report with the package's error for a bad report (the agent sends a whole one next time), or drop the restored parts largest first until it fits and note it in `errors`. Refusing is simpler and can't be gamed.

## How to test

In inventory's tests (with a database): with the limit lowered through a test hook, or with sections of real size, `Take` a run of reports each bringing a new large section and `errors` naming all earlier ones; assert `Take` refuses once the merged inventory would pass `MaxSize`, and `SELECT pg_column_size(inventory)`/`length(inventory::text)` never exceeds it. The ordinary case stays: a report with one unread section keeps the server's copy of it.

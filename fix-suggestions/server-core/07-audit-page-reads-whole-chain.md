# The company's audit page reads, parses and re-hashes the whole chain into memory on every view

- Severity: minor
- Confidence: confirmed (the code path); plausible as to when it hurts (not measured)
- Where: server/internal/audit/audit.go:151 (`Read`), :169 (`ReadUnchecked`), :209 (`readTx`), `Check`; called per page view at server/internal/web/web.go:1145 (and :1150 when broken), on exports at web.go:1330, :1378 and web/export.go:348

## What is wrong

`readTx` selects every entry of a chain with no limit and keeps each one, parsed and raw, in a slice:

```go
rows, err := tx.Query(ctx, `SELECT seq, entry, hash FROM audit_log WHERE chain = $1 AND ($2 < 0 OR seq <= $2)
                            ORDER BY seq`, chain, upTo)
...
out = append(out, Record{Entry: e, Raw: raw, Hash: h})
```

The company page calls `audit.Check(...)` for each view (web.go:1145), which goes through it with `upTo = -1`. A company's chain is kept whole unless its signed state sets a period (`audit_keep` 0), and even then at least two years stay. `After` (for wmanager-sign and the API) is limited by `MaxAfter`; this path isn't.

What a chain holds is not bounded by its administrators alone: computers add entries (`lost.step`, see the finding on its flood; `bios_password.*`; `computer.reset_*`), so do sign-ins through SSO, every action started and every token's write.

## How it fails

A company with a few hundred computers over two years, or one whose chain a computer flooded, has a chain of a million entries (about 0.5–1.5 KB each). Each view of the company's page by any of its members then reads 1 GB from PostgreSQL in a `REPEATABLE READ` transaction, unmarshals a million JSON entries and holds them (twice: `Raw` and `Entry`) until the page is rendered: seconds of CPU and several GB of the server's memory per request, for every tenant's users at once when two people open it. The kit's server has no memory to spare; the process is killed and all companies' agents lose their polls.

## How to fix

- Give the page a streaming check: a `audit.CheckTail(ctx, s, who, chain, seen, n)` that walks the rows as `readTx` does, links each hash, but keeps only the last `n` records (a ring of the page's size) and returns the head; nothing else is held.
- Better, don't re-hash from the start each time: keep, per chain, the last (seq, hash) this process verified (in memory, or the head in `audit_heads` together with a `verified_seq`), and verify only from there; a full check stays for `wmanager-server audit verify`, the export and the owner's page on demand.
- For the exports, write the entries to the response/ZIP as they are read instead of collecting them (`pgx.ForEachRow`).

## How to test

A benchmark `BenchmarkCheckLongChain` in server/internal/audit that appends 200 000 entries and measures `Check`'s allocations: with the fix they don't grow with the chain's length (assert with `testing.AllocsPerRun` on 1 000 vs 20 000 entries in an ordinary test: the same order of magnitude). A test that the tail check still returns `ErrBroken` for an entry changed in the middle (through the owner's connection, as the existing tests break a chain).

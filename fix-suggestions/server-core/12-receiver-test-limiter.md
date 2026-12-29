# The receivers' "test" limit is kept per receiver id and never pruned: removing and adding a receiver lifts it, and the map grows for good

- Severity: minor
- Confidence: confirmed by reading
- Where: server/internal/receivers/receivers.go:466-476 (`SendTest`); compare `mayTest` in server/internal/alerts/send.go (~:660), which is per company and prunes

## What is wrong

```go
if at, ok := s.tested[id]; ok && now.Sub(at) < alerts.TestEvery && !at.After(now) {
    return ErrTestTooSoon
}
s.tested[id] = now
```

The key is the receiver's id. A receiver removed and added again has a new id, so `TestEvery` never applies to it, and the old id's entry is never deleted.

## How it fails

`TestEvery` is there so that the server can't be made to send requests at will. An administrator of any company (or a script with their session) loops add receiver → test → remove: each test goes out at once, a POST, an OTLP export or a TLS/syslog connection from the server's address to a public host and port of their choice (safehttp keeps it off private addresses, not off other people's servers), with no limit on rate; each round leaves an entry in `tested` until the server restarts.

## How to fix

As `alerts.mayTest` does: under the mutex first delete entries older than `alerts.TestEvery`, and limit per company as well as per id, e.g. a second map `company → []time.Time` allowing at most the company's receivers limit (`Max`) tests per `TestEvery`. `SendTest` already reads the receiver's company in its transaction; return it from there.

## How to test

With the sender's fake clock: add, test and remove `Max`+1 receivers of one company within `TestEvery` → the last test returns `ErrTestTooSoon` and the fake HTTP client saw `Max` requests; advance the clock past `TestEvery`, test once more → sent, and `len(s.tested)` is 1.

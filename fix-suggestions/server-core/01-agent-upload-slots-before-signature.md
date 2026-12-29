# Agent API: server-wide upload slots are taken, and the body read, before the request's signature is checked

- Severity: important
- Confidence: confirmed
- Where: server/internal/agentapi/agentapi.go:325 (`signed`), server/internal/agentapi/logs.go:124-146 (`logSlot`, `slot`), server/internal/agentapi/agentapi.go:899 (`heldSlot`), server/internal/agentapi/files.go:18 (`fileSlot`), the routes in `Handler` (agentapi.go, the lines with `fileSlot`, `logSlot`, `heldSlot`, `a.slot(`); the limits `MaxHelds = 4`, `MaxFileSends = 2`, `MaxLogSends = 8`, `MaxReports = 8`, `MaxEventSends = 8`, `MaxOutageSends = 4`, `MaxWorkSends = 4`

## What is wrong

Every upload route wraps `signed` in a slot that is global to the server:

```go
mux.HandleFunc("POST "+Prefix+"actions/{id}/file", a.fileSlot(a.signed(a.filePart)))
mux.HandleFunc("POST "+Prefix+"logs", a.logSlot(a.signed(a.logs)))
mux.HandleFunc("POST "+Prefix+"held", a.heldSlot(a.signed(a.held)))
// inventory, events, outages, work/{id}: a.slot(&counter, Max..., ..., a.signed(...))
```

`slot` takes the place first and gives it back when the handler returns. Inside, `signed` checks only things anyone can write (the header's form, a time within 5 minutes, and that the computer id exists), and then reads the whole body before it verifies the signature:

```go
c, err := computers.Lookup(r.Context(), a.Store, id)     // only: does this id exist
...
body, err := io.ReadAll(r.Body)                           // up to 4 MiB (logs, file part), 16 MiB (work), a state (held)
...
d := agentproto.RequestDigest(a.server(), r.Method, r.URL.RequestURI(), at, body)
if a.server() == "" || !ecdsa.VerifyASN1(c.Key, d[:], sig) || !a.once(c.ID, d, now) {
```

So a place is held for as long as the body takes to arrive (the server's `ReadTimeout`, 30 s, cmd/wmanager-server/main.go:285) by a request that proves nothing: it needs a computer's id, not its key. A computer's id is not a secret (the SHA-256 of its public key: in the panel's addresses, the API, Loki's `computer` label, the audit log, e-mails). The per-computer guards that exist (`logsOf`, `eventsOf`) run inside the handler, after `signed` has read the body, so they don't limit this either; the other kinds have no per-computer guard at all.

## How it fails

Someone who knows one enrolled computer's id (any company's; a former employee, anyone who saw a panel page or a log line) opens, for each route, as many connections as it has places, each with `Authorization: WM-Agent id=<id>, time=<now>, sig=<any base64>`, a `Content-Length` of the route's limit and a body sent a few bytes at a time. Each holds its place for 30 s; reopened every 30 s (about 40 connections in all, a few bytes a second) they hold all of them for good. Every other computer of every company gets 429 on `POST logs`, `inventory`, `events`, `outages`, `work/{id}`, `held` and `actions/{id}/file`: no inventory or security events arrive (so the alerts made from them stop), diagnostics bundles can't be uploaded, restored computers can't prove their held state, network discovery results are dropped. Nothing is logged at more than the access log, since the requests end as 401 or a read timeout.

Behind a reverse proxy that buffers whole request bodies the slow bodies don't reach the server; the same requests sent at full speed, one after another, still keep the places busy and cost the server a body read and a signature check each, with no limit per address or per computer.

The same holds for one malicious enrolled computer of one company against all the others (with valid signatures it isn't even slowed by the 30 s).

## How to fix

1. Check the signature before the body is read. The digest already covers only `sha256(body)`, so let the agent say that hash and verify first: a new header, e.g. `X-WM-Body-SHA256: <hex>`; in `signed`, when it is there, compute `RequestDigest` from it (a variant taking the hash), run `ecdsa.VerifyASN1` and `once`, answer 401 at once when it fails, then read the body and compare its SHA-256 with the header (400 when it differs). Keep today's path for agents that don't send the header, until the lowest supported agent sends it.
2. Until every agent sends it (and as a second barrier), take a per-computer place before the body is read: in `signed`, after `computers.Lookup` and before `io.ReadAll`, allow one request with a body larger than `MaxBody` per computer id at a time (a `map[string]bool` under `a.mu`, as `logsOf`); and count the requests whose signature failed after a body was read per client address (`a.failedTry(addr)` / `a.mayTry(addr)`, as the enrollment does), refusing an address over the limit before its body is read. Then a known id blocks at most that one computer's uploads, and one address can't hold more than one place of a kind.
3. Move the global `slot` inside, after the signature check, when the hash header is present.

## How to test

An integration test in server/internal/agentapi (with the fake computer of the existing tests): start `MaxLogSends` requests to `POST logs` for a known computer id with a garbage signature and bodies that block (an `io.Pipe` never written to); assert that a correctly signed `POST logs` of another computer still gets 200 (today: 429). A second test: a request with the body-hash header and a wrong signature is answered 401 without the body being read (the pipe's writer sees no read). A third: the header's hash not the body's → 400, nothing kept.

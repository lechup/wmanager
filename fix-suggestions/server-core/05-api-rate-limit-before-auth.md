# API v1: the per-token rate limiter runs before the token is known, and scans its whole map on every request under a flood

- Severity: minor
- Confidence: confirmed
- Where: server/internal/apiv1/apiv1.go:144 (`authed`), :197 (`take`); server/internal/apitokens/apitokens.go:307 (`Authenticate`)

## What is wrong

`authed` counts a request against the SHA-256 of whatever follows `Bearer `, before anything says it is a token:

```go
key := apitokens.Hash(secret)
if wait, ok := a.take(string(key[:]), now); !ok {
```

`take` keeps one entry per key and tries to drop old ones whenever the map has more than 1000:

```go
if len(a.windows) > 1000 {
    for k, v := range a.windows {
        if v.minute != m {
            delete(a.windows, k)
        }
    }
}
```

Entries of the current minute are never dropped, so once more than 1000 different strings were sent in one minute, every later request of that minute (every token's, the real ones too) walks the whole map while holding `a.mu`, which all API requests take. The map itself is bounded only by how many requests arrive in a minute.

After the limiter, a string of the right form (`wmapi_` and 43 characters) that is no token costs a database transaction in `apitokens.Authenticate`; nothing limits these per client address (the panel's sign-in and the enrollment both have such a limit: `auth.Service.Allow`, `agentapi.mayTry`).

## How it fails

A client without any token sends `Authorization: Bearer wmapi_<43 random characters>`, a new one each time, at a few thousand requests a second. Within a minute the map holds a few hundred thousand entries; each request then iterates all of them under the mutex (quadratic work), and each also opens a transaction for the lookup. The real tokens' requests queue behind the mutex and the pool: the API stops answering, and the panel and the agents' polls share the same database pool.

## How to fix

- In `authed`, refuse a string that can't be a token before the limiter: `if len(secret) != apitokens.Length || !strings.HasPrefix(secret, apitokens.Prefix) { 401 }`.
- Count failed authentications per client address and refuse an address over a limit before the database is asked (reuse `auth.Service.Allow`-style counting: only `ErrUnknown` answers count, so an integration behind one address isn't slowed by its own valid requests).
- Key the per-token window by the token's id after `Authenticate` succeeded (or keep the hash but add the entry only for known tokens), so unknown strings never enter the map.
- Sweep at most once a minute: remember the minute of the last sweep (`a.swept`) and run the loop only when `m != a.swept`.

## How to test

A unit test of `take`: after 5000 distinct keys in one minute, a further call does not iterate the map (measure through an exported-for-test sweep counter, or assert the sweep ran once for that minute). A handler test: 100 requests with different well-formed unknown tokens from one address → the later ones are answered 429 without a call to the store (a store stub that counts transactions); a malformed bearer string is answered 401 and leaves `len(a.windows) == 0`.

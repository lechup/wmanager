# `Chain.CheckState` (and wmanager-sign before it) reads a whole state before checking its signature

- Severity: minor
- Confidence: confirmed (by reading)
- Where: verify/chain.go:183-201 (`CheckState`); sign/internal/app/state.go:150-156 (`loadStateOnly`: `parseState(srv)` then `ch.CheckState(*srv)`); sign/internal/home/home.go:382-403 (`Serial`, `Position`, only of states kept after a check)

## What is wrong

Every other check in `verify` follows the rule its comments state ("It runs before the statement is parsed: nothing
unsigned is read"): `VerifyState`, `VerifyJob`, `VerifyStop`, `VerifySession`, `Extend` call `checkSignedBy` first,
and `VerifyMark` reads only the type (`markType`) to pick the limits. `CheckState` does the opposite:

```go
func (c *Chain) CheckState(s Signed) (*State, error) {
    st, err := ParseState(s.Statement)          // up to 8 MiB, every regexp and map of the state, unsigned
    ...
    if _, err := checkSignedBy(s, c.Lists[st.Admins-1].keys(), TypeState); err != nil {
```

because it needs the state's `admins` to know which list's keys to check with. wmanager-sign does it twice for what
the server hands out (`parseState(srv)`, then `CheckState`), and the server does it for states read from its
database (server/internal/computers/computers.go:565).

## How it fails

No wrong state is accepted: the signature is still checked before the state is returned. But the strict parser,
with all its checks (overlap checks of networks, case folding of up to 10000 paths, the settings' URLs) runs on up to
8 MiB that anyone who can answer as the server wrote, in wmanager-sign on the administrator's computer. A fault in
any of that code is reachable without a signature, which the design otherwise rules out.

## How to fix

Read only what picks the keys, as `markType` does, then check the signature, then parse:

```go
func (c *Chain) CheckState(s Signed) (*State, error) {
    if len(s.Statement) > MaxSize[TypeState] { return nil, bad(...) }
    var h struct{ Admins int64 `json:"admins"` }
    if json.Unmarshal(s.Statement, &h) != nil || h.Admins < 1 || h.Admins > int64(len(c.Lists)) {
        return nil, bad("state: signed under no admin list held")
    }
    if _, err := checkSignedBy(s, c.Lists[h.Admins-1].keys(), TypeState); err != nil { ... }
    st, err := ParseState(s.Statement)
    ... // company, st.Admins == h.Admins, peopleApart as now
}
```

In `loadStateOnly` drop the `parseState(srv)` before the check: call `ch.CheckState(*srv)` first and take the
company's mismatch from its error (`state.notours`); keep the "signed by a former administrator" branch on the state
it returns.

## How to test

In verify/chain_test.go: a state whose body fails `ParseState` (an unknown member) and whose signature is by a key
of no list: `CheckState` must answer `ErrSignature`, not `ErrStatement` (today it answers `ErrStatement`). And a
correctly signed state under an earlier list still checks.

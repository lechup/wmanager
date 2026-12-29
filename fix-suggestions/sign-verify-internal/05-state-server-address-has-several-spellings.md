# `verify.checkServer` takes several spellings of one server's address, unlike `serveraddr.Normalize`

- Severity: minor
- Confidence: confirmed (run: each address below passes `verify.ParseState`)
- Where: verify/statement.go:901-923 (`checkServer`); internal/serveraddr/serveraddr.go:23-53 (`Normalize`)

## What is wrong

`checkServer` says "one address has one spelling", but it only lower-cases the host and re-prints the port:

```go
want := "https://" + strings.ToLower(u.Hostname())
...
if p := u.Port(); p != "" { ... want += ":" + strconv.Itoa(n) }
if raw != want { return bad(...) }
```

A state passes with any of: `https://host:443` (the default port written out), `https://host.` (a trailing dot),
`https://[0:0:0:0:0:0:0:1]` and `https://[::ffff:1.2.3.4]` (IPv6 not in its short form, or with a dotted part),
`https://ho_st`, `https://-host`, `https://host..x`, `https://0x7f.1` (not host names). The agent and
wmanager-sign keep the server's address as `serveraddr.Normalize` writes it (no `:443`, host names by a strict
pattern, IPv6 parsed) and compare the state's `server` with it as text (agent/internal/agent/agent.go:362,410,
copy.go:416; server/internal/statements/statements.go:429).

## How it fails

A state signed with `"server": "https://wm.example.com:443"` (by a tool other than wmanager-sign, a later
wmanager-sign that takes the address from elsewhere, or a test) is a valid statement for `verify`, the server and
wmanager-sign's own re-check, and is then refused by every agent ("the state names the server …, not this one"):
the company's computers take no state until another is signed. Two checks of "the same address" that disagree are
also a trap for any later code that compares addresses after parsing instead of as text.

## How to fix

Make the statement's rule the one rule: in `checkServer`

```go
func checkServer(raw string) error {
    if n, err := serveraddr.Normalize(raw); err != nil || n != raw {
        return bad("state: server %q is not written as https://host[:port] (lower case, no default port)", clip(raw))
    }
    return nil
}
```

(`internal/serveraddr` imports nothing of wmanager, so `verify` can import it.) This refuses `:443`; agents of the
releases so far would have refused such a state anyway. Mention it in docs/statements.md where `server` is described.

## How to test

In verify/state_test.go, a table: `https://host`, `https://host:8443`, `https://1.2.3.4`, `https://[::1]` pass;
`https://host:443`, `https://host.`, `https://[0:0:0:0:0:0:0:1]`, `https://ho_st`, `https://HOST`,
`https://host/`, `https://user@host` are refused. And one property test: for every accepted address,
`serveraddr.Normalize(a) == a`.

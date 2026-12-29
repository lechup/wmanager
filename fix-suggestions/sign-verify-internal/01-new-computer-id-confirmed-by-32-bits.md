# A new computer is confirmed by only 32 bits of its id, which a hacked server can match with a key of its own

- Severity: important
- Confidence: confirmed (the code path and the arithmetic; the grinding itself was not run)
- Where: sign/internal/app/state.go:1240-1251 (`signState`), agent/internal/enroll/enroll.go:115 (what the installer shows), sign/internal/app/lang/*.json (`state.typeid`), docs/architecture.md "New computers are added by their id", docs/sign.md, docs/agent.md

## What is wrong

A computer's id is the SHA-256 of its public key (`agentproto.ID`). When a draft adds a computer the state held
doesn't list, `wmanager-sign` asks the administrator to type what the installer showed, and compares only the first
8 hex characters:

```go
got, err := a.ask("state.typeid", show.Visible(co.Name))
...
if !strings.EqualFold(strings.TrimSpace(got), co.ID[:8]) {
    return a.fail("err.idmismatch", show.Visible(co.Name))
}
```

and the installer shows only those 8 (`c.Say("enroll.done", show.Visible(id.Name), id.Computer[:8])`).

8 hex characters are 32 bits. The id in the draft comes from the server. A server that knows the real computer's id
(it enrolled there) needs about 2^32 key generations (P-256 public keys made by adding G each step, one SHA-256 of
91 bytes each: minutes to a few hours of one ordinary machine, less on a GPU) to make a key pair of its own whose id
starts with the same 8 characters. Everything else in wmanager-sign that guards against "the server puts a key of
its own in place of the one meant" asks for 128 bits (an administrator's key, a person's key, the company's
fingerprint: `verify.MatchesFingerprint`). This one check is 2^96 times weaker than its neighbours.

The documents state the purpose as "the server can't swap two waiting computers", which 8 characters do achieve; but
other guarantees rest on the same check: docs/architecture.md lists under what a hacked server **can't** do: "put a
WireGuard key of its own on the company's VPN server in a computer's place ... only those whose signature checks
with the key of a computer of the signed state (its id is that key's hash)", and v2's viewer "checks against the
computer's id in its verified state".

## How it fails

1. OFFICE-03 enrolls; its installer shows `3f9a01c2`. The hacked server learns the full id.
2. The server grinds a P-256 key whose SPKI hashes to `3f9a01c2…` (other 56 characters differ), and puts
   `{"id": "<its own id>", "name": "OFFICE-03", "groups": [...]}` in the state's draft (it may hold the draft back
   until the key is found; the panel shows whatever it likes).
3. The administrator runs `wmanager-sign sign`, sees `+ OFFICE-03 (3f9a01c2), groups …`, types `3f9a01c2` as the
   installer showed. The check passes, the state is signed.
4. The signed state now names the server's key as OFFICE-03. `wmanager-sign wireguard` prints the server's own
   WireGuard key (signed with that key, fresh) as OFFICE-03's peer with OFFICE-03's address: pasted on the VPN
   server, it lets the attacker into the company's network. In v2 the attacker's machine passes the viewer's check
   as OFFICE-03. The real OFFICE-03 is unlisted (it gets `default_new` only).

## How to fix

Confirm a new computer by as much of its id as a key: the fingerprint form already used everywhere else.

- `agent/internal/enroll/enroll.go`: show `verify.Fingerprint(idBytes)` (the first 128 bits in 8 groups of 4), or
  at the very least 20 hex characters (80 bits), instead of `id.Computer[:8]`.
- `sign/internal/app/state.go` (`signState`): replace the `co.ID[:8]` comparison by

```go
id, _ := hex.DecodeString(co.ID) // 64 hex, checked by ParseState
if len(id) != 32 || !verify.MatchesFingerprint([32]byte(id), got) {
    return a.fail("err.idmismatch", show.Visible(co.Name))
}
```

- Update `state.typeid` in the ten language files, docs/architecture.md, docs/sign.md, docs/agent.md,
  docs/state.md. The short `(3f9a01c2)` shown in listings and the 8 characters typed for a lost mark
  (`signMark`, a guard against a slip for a computer already in the verified state) can stay.

## How to test

In sign/internal/app/state_test.go: a draft that adds a computer whose id shares its first 8 characters with the id
"the installer showed" but differs after them; typing the installer's 8 characters, or the installer's full
fingerprint, must end in `err.idmismatch` and no signature (`a.signatures` unchanged); typing the draft id's own
fingerprint signs. In agent/internal/enroll tests: the last line shows the fingerprint, not 8 characters.

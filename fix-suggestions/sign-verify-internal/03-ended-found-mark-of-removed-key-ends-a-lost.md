# A found mark first seen after its signer's key was removed (it can be backdated) ends a lost computer's mark in `wireguard` and `remark`

- Severity: minor (needs a removed administrator's key in the attacker's hands and a server that hands out the mark)
- Confidence: confirmed (by reading the code paths; no test run)
- Where: sign/internal/app/mark.go:55-69 (`classifyMark`), :86-115 (`checkedMarks`), :336-344 (`lostComputers`), :265-293 (`remark`); sign/internal/app/wireguard.go:76-82,188

## What is wrong

`classifyMark` takes a mark that checks under a *start* of the chain as "ended": signed by a key that a later admin
list dropped. Its only guard against a mark made with the key after it was dropped is the time the mark itself
claims:

```go
hm := heldMark{signed: sg, mark: m, ended: i < len(ch.Lists), ...}
if hm.ended && m.SignedAt.After(ch.Lists[i].SignedAt.Add(verify.MarkAhead)) {
    return heldMark{}, false
}
```

`signed_at` is written by the signer, so the holder of a dropped key writes any earlier time. Such a mark is then
sorted with the others by that time (`checkedMarks`), kept as the computer's newest (`h.Marks[id] = out[id][0].signed`),
and the newest decides:

```go
func lostComputers(marks map[string][]heldMark) map[string]bool {
    ...
    if ms[0].mark.Type == verify.TypeLost { out[id] = true }
```

and in `remark`: `if !newest.ended || newest.mark.Type != verify.TypeLost { continue }`.

So an ended `found` that wmanager-sign never saw while its key was an administrator's overrides a standing `lost`
signed by a current administrator. The agents and the server do not take it (`VerifyMark` under the whole chain
fails); only wmanager-sign does.

## How it fails

An administrator's laptop and security key are stolen (PIN known or shoulder-surfed). Admin B marks the laptop
lost at T1, then signs admin list N at TN > T1 that drops the stolen key. The thief, with a hacked server, signs
`found` for the laptop with the dropped key and `signed_at` = T1 + 1 s, and the server lists it among the marks.

- `wmanager-sign wireguard`: the laptop's marks are `found (T1+1s, ended)`, `lost (T1, standing)`; the newest is a
  found, `lost[co.ID]` is false, and the laptop's WireGuard key is printed as a `[Peer]` again instead of the
  `wireguard.lostkey` comment. Pasted on the VPN server, the stolen laptop is let in.
- `remark` (after a later list drops B's key and ends the real `lost`): the newest mark is the forged found, so the
  lost is never offered to be signed again.
- The forged mark replaces the genuine one in `home.Company.Marks`.

## How to fix

A mark that has ended proves something only if it was known here while it stood. In `checkedMarks`:

- classify each mark as now; for an **ended** one, count it only when it is byte for byte the mark kept in
  `h.Marks` for that computer (seen or signed here before), otherwise mark it `unproven`;
- an unproven mark is shown (`showMarks`, with its own words: "first seen after its signer's key was removed") but
  is left out when the newest is picked for `lostComputers`, `remark`, `signMark`'s "not older than" check and
  `h.Marks`;
- keep `h.Marks` as now for the others.

```go
if hm.ended {
    kept, ok := h.Marks[hm.mark.Computer]
    hm.unproven = !ok || !bytes.Equal(kept.Statement, sg.Statement)
}
```

(A found that really ended unseen here leaves the computer shown as lost in `wireguard`: the safe side, said in a
comment line, ended by signing a found under the newest list.)

## How to test

In sign/internal/app/mark_test.go and wireguard_test.go: chain of two lists, the second dropping key K; a `lost`
signed by a key of both lists at T1; the server gives besides it a `found` signed by K with `signed_at` between T1
and the second list's time, never kept in the home. Assert: `wireguard` prints the computer's key only as the
lost comment, not as a `[Peer]`; `h.Marks` still holds the lost. A second case: the same found kept in `h.Marks`
before the second list is taken still ends the lost.

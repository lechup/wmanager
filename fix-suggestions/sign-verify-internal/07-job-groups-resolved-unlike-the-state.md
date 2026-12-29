# `signJob` turns a draft's groups into computers by exact case and own groups only, unlike every other place

- Severity: minor
- Confidence: confirmed (by reading); what the panel sends today avoids most of it
- Where: sign/internal/app/job.go:93-104 (`signJob`); verify/state.go:522-575 (`ViewOf`), verify/rights.go:95-109 (`InUnits`), verify/actions.go:168-172 (`MayRun`)

## What is wrong

Everywhere a computer's groups count (which files it gets, a person's units, who may run an action, the WireGuard
section's members) they are the default groups and its own, compared regardless of case (`State.ViewOf`,
`strings.EqualFold`). `signJob` alone does:

```go
for _, g := range dr.Groups {
    n := 0
    for _, co := range held.Computers {
        if slices.Contains(co.Groups, g) {      // exact case, the computer's own groups only
            ids[co.ID] = true
            n++
        }
    }
    if n == 0 { return a.fail("err.emptygroup", show.Visible(g)) }
}
```

`ParseState` allows two computers to spell one group differently (`checkNames` looks at one list at a time), and a
group may be a computer's only through `default`.

## How it fails

- OFFICE-01 has `["Finance"]`, OFFICE-02 has `["finance"]`: one group everywhere else (one folder, one set of
  files). A job for the group `finance` is signed for OFFICE-02 only. The screen lists the computers, but says
  "from the groups finance, as the state verified here has them", which isn't so; a fix meant for the whole group
  misses half of it, silently if the list is long.
- A draft naming a group of `default` (the API or a later panel; today's panel offers own groups only) ends in
  `err.emptygroup` though every listed computer is in it.

## How to fix

Resolve through the state's own view, in `signJob`:

```go
for _, g := range dr.Groups {
    n := 0
    for _, co := range held.Computers {
        if slices.ContainsFunc(held.ViewOf(co.ID).Groups, func(h string) bool { return strings.EqualFold(h, g) }) {
            ids[co.ID] = true
            n++
        }
    }
    ...
}
```

and the same in the panel's preview (server/internal/web/jobs.go:219-236, 554), so both show the same computers.
(`ViewOf` walks the computers each call: build the views once before the loop.)

## How to test

In sign/internal/app/job_test.go: a state with `default: ["all"]`, OFFICE-01 `["Finance"]`, OFFICE-02
`["finance"]`; a job draft for `groups: ["finance"]` is signed for both ids; one for `groups: ["all"]` for every
listed computer; one for a group no computer has still fails with `err.emptygroup`.

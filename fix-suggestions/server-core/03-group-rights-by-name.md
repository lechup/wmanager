# Rights given by group name are not followed through a group's rename or removal: a name used again hands them to another group's computers

- Severity: minor
- Confidence: confirmed (the code paths); plausible as to how often names are reused
- Where: server/internal/statements/edits.go:144 (`RenameGroup`), :206 (`RemoveGroup`); server/internal/statements/rights.go:80 (`scopeOf`), :128 (`UnitComputers`), :182 (`SetMemberRights`); server/internal/apitokens/apitokens.go (`ScopeOf`, `Spec.check`); server/internal/sso/signin.go (`setRoles`, the mapping's `Units`)

## What is wrong

Three places keep "units" as group names outside the signed state:

- `member_rights.groups` (a person's rights "data"/"actions" for their units),
- `api_tokens.groups` (a token's units),
- the SSO mapping's rules (`Rule.Units`, copied into `member_rights.groups` at each sign-in).

They are matched against the newest signed state by name only, each time they are used:

```go
for _, g := range st.ViewOf(pc.ID).Groups {
    mine = mine || slices.ContainsFunc(groups, func(u string) bool { return strings.EqualFold(u, g) })
}
```

`RenameGroup` and `RemoveGroup` rewrite every reference inside the draft (default groups, computers, people, actions, files, versions, windows) but none of these three, and nothing else does when the state is signed (`SubmitState`). `SetMemberRights` doesn't check that a group exists at all (only `verify.CheckGroupName`), so a stale name is also kept when the rights are saved again.

## How it fails

1. Person P has the rights `data` and `actions` for the unit "Warehouse"; an API token T has `groups: ["Warehouse"]`.
2. An administrator renames the group to "Logistics" and signs the state. P and T silently lose every computer (their stored name matches nothing); the panel's rights page still lists "Warehouse".
3. Months later an administrator makes a new group "Warehouse" (or renames another one to it), e.g. for the directors' laptops kept in the warehouse office, and signs it. P now reads those computers' inventory, runs, alerts and security events and starts actions on them; T reads them through the API and starts its actions there. No audit entry says P's or T's rights changed: the last `member.rights` / `token.make` entries are from step 1.

The same after "remove group, later add a group of that name".

## How to fix

Follow the names when the state that changes them is taken, and stop keeping names that match nothing:

- In `SubmitState` (statements.go), after the state is verified and before the audit entry: compare the groups of the previous newest state with the new one's (`Groups(verify.DraftOf(st))`). For each stored name in `member_rights.groups` and `api_tokens.groups` of the company that the new state no longer has, remove it from the row, and write an audit entry (`member.rights` / `token.units`, with the name dropped) so the change of rights is on record. A token left with no unit and not `all_units` then matches nothing, as today, but can't come back to life.
- To follow a rename instead of dropping: record the rename when it is made (`RenameGroup` is called from the panel's editor through `EditNext`): keep `renamed: [{from, to}]` next to the draft in `next_states` (not in the signed body), and apply it to `member_rights.groups`, `api_tokens.groups` and the owner's/company's SSO mapping `Units` in `settleNext`, in the same transaction as the state.
- In `SetMemberRights`, refuse a group the newest state (or the next state's draft) doesn't have, as `apitokens.Spec.check` already does for a new token (`BadError{"units"}`).
- For the SSO mapping: when a rule names a unit the newest state doesn't have, show it on the connection's page and leave it out of `member_rights.groups` in `setRoles`.

## How to test

In server/internal/statements: sign a state with group "A" (computer X), give a person the right `data` for "A"; sign a state where "A" is renamed "B": assert `ScopeOf` gives the person X still (rename followed) or nothing and `member_rights.groups` no longer holds "A" (dropped), with the audit entry there; then sign a state with a new group "A" holding computer Y only and assert `ScopeOf(...).May("data", Y)` is false. The same for a token in server/internal/apitokens (`ScopeOf`). A test of `SetMemberRights` with an unknown group: `ErrBadRights`.

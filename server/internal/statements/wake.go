package statements

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// The wake action and the computers' MAC addresses in the next state (v1.4, part 17b, docs/v1.4.md "17 Wake-on-LAN"):
// an administrator puts the action in with the groups whose computers may send it and those whose computers it may
// wake; the state gives each computer it may wake its cable adapter's MAC address, which the agent sends to and
// wmanager-sign shows. Decided 2026-12-18: each edit of the next state takes them from the computers' newest
// inventories (a computer without a cable adapter in its newest, on Wi-Fi say, keeps the one it had), and the state's
// page says how many differ, with a button that takes them; only the computers the action may wake have one (none
// without the action), so the state carries no address it doesn't need.

// WakeLimit is the wake action's time limit, in seconds: its packets go at once.
const WakeLimit = 60

// SetWake puts the wake action in the draft (the one there replaced): sent by the computers of groups, waking those
// of targets (each a group the draft names), its runs an hour on each sender.
func SetWake(d *verify.StateDraft, groups, targets []string, perHour int) error {
	for _, g := range slices.Concat(groups, targets) {
		if !hasGroup(d, g) {
			return ErrNoGroup
		}
	}
	a := verify.Action{Name: verify.WakeAction, Groups: slices.Clone(groups), Targets: slices.Clone(targets), RunAs: "system",
		Params: []verify.ActionParam{{Name: verify.ParamComputer, Kind: verify.ParamComputer}}, PerHour: perHour, Limit: WakeLimit}
	actions := slices.Clone(d.Actions)
	if i := slices.IndexFunc(actions, func(x verify.Action) bool { return x.Name == a.Name }); i >= 0 {
		actions[i] = a
	} else {
		actions = append(actions, a)
	}
	if err := verify.CheckActions(&verify.State{Actions: actions, Files: d.Files}); err != nil {
		return fmt.Errorf("%w: %w", ErrActionBounds, err)
	}
	d.Actions = actions
	return nil
}

// cableMACs is the MAC address of each computer of the company that its newest inventory gives a cable adapter:
// one with a default gateway first (a dock's, in use), then the lowest; none for a computer without one. Only a MAC
// address that is one (6 bytes, not a group's nor all zero) is chosen, so a bad one an agent gave hides none.
func cableMACs(ctx context.Context, tx pgx.Tx, companyID string) (map[string]string, error) {
	rows, err := tx.Query(ctx, `
		SELECT DISTINCT ON (i.computer_id) i.computer_id, a.key
		FROM inventories i
		CROSS JOIN LATERAL jsonb_each(CASE WHEN jsonb_typeof(i.now -> 'adapters') = 'object' THEN i.now -> 'adapters'
		                                    ELSE '{}'::jsonb END) a
		WHERE i.company_id = $1 AND jsonb_typeof(a.value) = 'object' AND a.value ->> 'kind' = 'cable'
		  AND a.key ~* '^[0-9a-f]{2}([:-][0-9a-f]{2}){5}$' AND substr(lower(a.key), 2, 1) IN ('0', '2', '4', '6', '8', 'a', 'c', 'e')
		  AND translate(a.key, ':-', '') <> '000000000000'
		ORDER BY i.computer_id, coalesce(a.value ->> 'gateway', '') = '', lower(a.key) COLLATE "C"`, companyID)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for rows.Next() {
		var id, mac string
		if err := rows.Scan(&id, &mac); err != nil {
			return nil, err
		}
		if m, ok := verify.NormalMAC(mac); ok {
			out[id] = m
		}
	}
	return out, rows.Err()
}

// targeted says which of the draft's computers its wake action may wake (none without it): those in one of its
// targets, by the default groups or their own (as verify.State.MayTarget, for the computers the draft lists, at once).
func targeted(d verify.StateDraft) func(verify.Computer) bool {
	i := slices.IndexFunc(d.Actions, func(a verify.Action) bool { return a.Name == verify.WakeAction })
	if i < 0 {
		return func(verify.Computer) bool { return false }
	}
	targets := map[string]bool{}
	for _, g := range d.Actions[i].Targets {
		targets[strings.ToLower(g)] = true
	}
	in := func(g string) bool { return targets[strings.ToLower(g)] }
	all := slices.ContainsFunc(d.Default, in)
	return func(c verify.Computer) bool { return all || slices.ContainsFunc(c.Groups, in) }
}

// wakeMACs is the MAC address the draft's computers would have with the inventories' (macs): the action's targets
// theirs, or the one they had when the inventory gives none; the others none, all none without the action.
func wakeMACs(d verify.StateDraft, macs map[string]string) map[string]string {
	out := map[string]string{}
	may := targeted(d)
	for _, c := range d.Computers {
		if !may(c) {
			continue
		}
		if m, ok := macs[c.ID]; ok {
			out[c.ID] = m
		} else if c.MAC != "" {
			out[c.ID] = c.MAC
		}
	}
	return out
}

// needsMACs says whether the draft's MAC addresses depend on the inventories: it has the wake action, or a computer
// has one (to be taken away).
func needsMACs(d verify.StateDraft) bool {
	return slices.ContainsFunc(d.Actions, func(a verify.Action) bool { return a.Name == verify.WakeAction }) ||
		slices.ContainsFunc(d.Computers, func(c verify.Computer) bool { return c.MAC != "" })
}

// fillMACs gives the draft's computers their MAC addresses (wakeMACs).
func fillMACs(d *verify.StateDraft, macs map[string]string) {
	want := wakeMACs(*d, macs)
	if !slices.ContainsFunc(d.Computers, func(c verify.Computer) bool { return c.MAC != want[c.ID] }) {
		return
	}
	cs := slices.Clone(d.Computers)
	for i := range cs {
		cs[i].MAC = want[cs[i].ID]
	}
	d.Computers = cs
}

// MACsBehind is how many of the draft's computers (a company's next state's, as NextState gave it to one of its
// administrators) have a MAC address other than their newest inventories would give them, for the state's page.
func MACsBehind(ctx context.Context, s *store.Store, accountID, companyID string, d verify.StateDraft) (int, error) {
	if !needsMACs(d) {
		return 0, nil
	}
	n := 0
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		macs, err := cableMACs(ctx, tx, companyID)
		want := wakeMACs(d, macs)
		for _, c := range d.Computers {
			if c.MAC != want[c.ID] {
				n++
			}
		}
		return err
	})
	return n, err
}

// WakeTargets says how many of the draft's computers the wake action may wake, and which of them have no MAC address
// (no cable adapter seen), by name (sorted).
func WakeTargets(d verify.StateDraft) (n int, without []string) {
	may := targeted(d)
	for _, c := range d.Computers {
		if may(c) {
			n++
			if c.MAC == "" {
				without = append(without, c.Name)
			}
		}
	}
	slices.SortFunc(without, strings.Compare)
	return n, without
}

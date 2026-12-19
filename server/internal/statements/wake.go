package statements

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/networks"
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

// Errors of waking a computer from its page (v1.4, part 17c).
var (
	// ErrNoWakeMAC is a computer the newest state gives no MAC address (no cable adapter seen when it was signed)
	ErrNoWakeMAC = errors.New("statements: the newest state has no MAC address of the computer")
	// ErrAwake is a computer polling now: nothing to wake
	ErrAwake = errors.New("statements: the computer polls now")
	// ErrWaking is a computer a run of the wake action waits or runs for: asked once, it isn't again until they end
	ErrWaking = errors.New("statements: the computer is being woken now")
	// ErrNoWakeNetwork is a computer whose last poll wasn't in a signed network with waking on
	ErrNoWakeNetwork = errors.New("statements: the computer wasn't last in a signed network with waking on")
	// ErrNoSender is no computer that may send the wake action polling in those networks now (or each past its runs
	// an hour)
	ErrNoSender = errors.New("statements: no computer that may send it polls in its networks now")
)

// WakeSender is a computer asked to send the magic packet, and the network it was picked for.
type WakeSender struct {
	Computer, Name, Network string
}

// StartWake asks computers to wake a computer that doesn't poll now, for a person with the right "actions" over it
// (an administrator: any): the newest state's wake action may wake it and gives its MAC address, and no run of it
// waits or runs for it; in each signed network with waking on that its last poll told it was in, one computer polling
// there now (networks.InWithin) that the state lists in the action's groups, not marked lost, of level 5 and under its
// runs an hour, is handed the action: one that refused or failed it in the last hour last, then a cable's, one on
// mains, the one heard from last. One run (the audit log names it), whose id it returns. The senders need not be the
// person's: the server picks them, and a magic packet only wakes (docs/v1.4.md "17 Wake-on-LAN").
func StartWake(ctx context.Context, s *store.Store, accountID, companyID, target string, now time.Time) (string, []WakeSender, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	id := hex.EncodeToString(b)
	var senders []WakeSender
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		sc, err := scopeOf(ctx, tx, accountID, companyID)
		if err != nil {
			return err
		}
		if !sc.May(RightActions, target) {
			return ErrNotAdmin
		}
		var signed []byte // the newest state, as NewestState has it
		err = tx.QueryRow(ctx, `SELECT signed FROM statements WHERE company_id = $1 AND type = 'state'
		                        ORDER BY admins DESC, serial DESC LIMIT 1`, companyID).Scan(&signed)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoStateAction
		}
		if err != nil {
			return err
		}
		st, err := parsedState(signed)
		if err != nil {
			return err
		}
		a := st.Action(verify.WakeAction)
		if a == nil {
			return ErrNoStateAction
		}
		if !st.MayTarget(a, target) {
			return ErrNotWakeTarget
		}
		// (MayTarget: the state lists it)
		if i := slices.IndexFunc(st.Computers, func(c verify.Computer) bool { return c.ID == target }); st.Computers[i].MAC == "" {
			return ErrNoWakeMAC
		}
		// Its row locked first: two asking to wake it at once, the second sees the first's run
		var last *time.Time
		var raw []byte
		err = tx.QueryRow(ctx, `SELECT last_contact, networks_now FROM computers WHERE company_id = $1 AND id = $2 FOR UPDATE`,
			companyID, target).Scan(&last, &raw)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotWakeTarget // (removed since the state was signed)
		}
		if err != nil {
			return err
		}
		if last != nil && !last.Before(now.Add(-networks.InWithin)) {
			return ErrAwake
		}
		var busy bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM action_runs WHERE company_id = $1 AND action = $2 AND params ->> $3 = $4
		                              AND requested_at > $5 AND (status = 'running' OR (status = 'waiting' AND expires > $6)))`,
			companyID, verify.WakeAction, verify.ParamComputer, target, now.Add(-ActionWait), now).Scan(&busy); err != nil {
			return err
		}
		if busy {
			return ErrWaking
		}
		var in []agentproto.InNetwork
		if err := json.Unmarshal(raw, &in); err != nil {
			return err
		}
		var nets []string // the signed networks with waking on it was last in, in the state's order
		for _, n := range st.Networks {
			if n.Wake && slices.ContainsFunc(in, func(x agentproto.InNetwork) bool { return x.ID == n.ID }) {
				nets = append(nets, n.ID)
			}
		}
		if len(nets) == 0 {
			return ErrNoWakeNetwork
		}
		// The computers polling in them now locked, by their ids (as StartActionBy locks them): one asking at the same
		// time waits here, and its count below, a statement of its own, sees the runs inserted before
		rows, err := tx.Query(ctx, `SELECT c.id FROM computers c
			WHERE c.company_id = $1 AND c.id <> $2 AND c.last_contact >= $3
			  AND EXISTS (SELECT 1 FROM jsonb_array_elements(c.networks_now) x WHERE x ->> 'id' = ANY($4::text[]))
			ORDER BY c.id FOR UPDATE`, companyID, target, now.Add(-networks.InWithin), nets)
		if err != nil {
			return err
		}
		if _, err := pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
			return err
		}
		picked := map[string]bool{}
		for _, n := range nets {
			rows, err := tx.Query(ctx, `
				SELECT c.id, coalesce(c.name, ''),
				       (SELECT count(*) FROM action_runs r WHERE r.company_id = c.company_id AND r.computer_id = c.id
				          AND r.action = $5 AND r.requested_at > $4 AND r.status NOT IN ('refused', 'expired'))
				FROM computers c
				WHERE c.company_id = $1 AND c.id <> $2 AND c.lost IS NULL AND c.state_level >= $6 AND c.last_contact >= $7
				  AND c.networks_now @> jsonb_build_array(jsonb_build_object('id', $3::text))
				ORDER BY EXISTS (SELECT 1 FROM action_runs r WHERE r.company_id = c.company_id AND r.computer_id = c.id
				                   AND r.action = $5 AND r.requested_at > $4 AND r.status IN ('refused', 'failed')),
				         c.networks_now @> jsonb_build_array(jsonb_build_object('id', $3::text, 'cable', true)) DESC,
				         coalesce(c.on_mains, false) DESC, c.last_contact DESC, c.id`,
				companyID, target, n, now.Add(-time.Hour), verify.WakeAction, verify.NetworksLevel, now.Add(-networks.InWithin))
			if err != nil {
				return err
			}
			type candidate struct {
				id, name string
				runs     int
			}
			cs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (candidate, error) {
				var c candidate
				return c, r.Scan(&c.id, &c.name, &c.runs)
			})
			if err != nil {
				return err
			}
			for _, c := range cs {
				if !st.ViewOf(c.id).Listed || !a.MayRun(st.ViewOf(c.id).Groups) || c.runs >= a.PerHour {
					continue
				}
				if !picked[c.id] { // (one in two networks: one run)
					picked[c.id] = true
					senders = append(senders, WakeSender{Computer: c.id, Name: c.name, Network: n})
				}
				break
			}
		}
		if len(senders) == 0 {
			return ErrNoSender
		}
		params, err := json.Marshal(map[string]string{verify.ParamComputer: target})
		if err != nil {
			return err
		}
		for _, c := range senders {
			if _, err := tx.Exec(ctx, `INSERT INTO action_runs (company_id, id, computer_id, action, params, requested_by, requested_at, expires)
			                           VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
				companyID, id, c.Computer, verify.WakeAction, params, accountID, now, now.Add(ActionWait)); err != nil {
				return err
			}
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "action.started",
			map[string]any{"action": verify.WakeAction, "id": id, "computers": len(senders), "params": map[string]string{verify.ParamComputer: target}})
		return err
	})
	if err != nil {
		return "", nil, err
	}
	return id, senders, nil
}

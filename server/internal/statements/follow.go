package statements

import (
	"context"
	"encoding/json/v2"
	"errors"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/verify"
)

// The rights given by a group's name follow the group (server-core/03, decided 2026-12-29; what takes them away
// decided again the same day): a person's units in the panel (member_rights), an API token's (api_tokens) and an SSO
// rule's (sso_connections' mapping, the company's own and the owner's for the company) name groups, which the newest
// state resolves by name. A group renamed or removed in the next state's editor (RenameNextGroup, RemoveNextGroup) is
// kept with it as a GroupEdit, in their order, and with the draft sent from it; when the state signed from that draft
// is kept, its edits still waiting are done to the rights' names one after another, each in the company's audit log.
// Nothing else changes them: a name that is in no state (a group planned), or no longer in one (its computers moved
// to other groups), keeps its rights, given ahead, until a group has it. A name used again after its group was
// renamed or removed gets none of that group's rights, as they went with it.

// GroupEdit is a group renamed (To its new name) or removed (To "") in the next state's editor: kept with it, and
// with each draft sent from it, until a state signed from one of them is kept. ID tells it apart, so that the draft
// kept does only those not done yet (another draft sent from the next state, kept before, may have done some).
type GroupEdit struct {
	ID   string `json:"id"`
	From string `json:"from"`
	To   string `json:"to,omitempty"`
}

// MaxGroupEdits is how many group edits the next state keeps waiting: past them, a rename or a removal is refused
// (ErrTooManyGroupEdits) until a state signed from it is kept.
const MaxGroupEdits = 100

// ErrTooManyGroupEdits is a rename or a removal of a group past MaxGroupEdits waiting.
var ErrTooManyGroupEdits = errors.New("statements: too many groups renamed or removed wait for a state signed with them")

// followNames is a list of groups' names after the edits, done one after another (names regardless of case; a name
// renamed to one the list has already is there once), and which of the edits changed it.
func followNames(gs []string, edits []GroupEdit) (out []string, took []int) {
	out = slices.Clone(gs)
	for i, e := range edits {
		changed := false
		var next []string
		for _, g := range out {
			if strings.EqualFold(g, e.From) {
				changed = true
				if e.To == "" {
					continue
				}
				g = e.To
			}
			if !hasName(next, g) {
				next = append(next, g)
			}
		}
		if changed {
			out, took = next, append(took, i)
		}
	}
	if out == nil {
		out = []string{}
	}
	return out, took
}

// GroupNames are the groups a state has, as the editor names them (Groups): nil for no state.
func GroupNames(st *verify.State) []string {
	if st == nil {
		return nil
	}
	var out []string
	for _, g := range Groups(verify.DraftOf(st)) {
		out = append(out, g.Name)
	}
	return out
}

func hasName(names []string, g string) bool {
	return slices.ContainsFunc(names, func(x string) bool { return strings.EqualFold(x, g) })
}

// groupChange is a group's rights moved to another name (To) or taken away (To ""), and whose; Dropped the SSO rules
// for a person it left with no units, which went (their connection and group).
type groupChange struct {
	From, To               string
	Members, Tokens, Conns []string
	Dropped                []map[string]string
}

func (c *groupChange) details() map[string]any {
	d := map[string]any{"group": c.From, "members": c.Members, "tokens": c.Tokens, "sso_connections": c.Conns}
	if c.To != "" {
		d["to"] = c.To
	}
	if len(c.Dropped) > 0 {
		d["sso_rules_dropped"] = c.Dropped
	}
	return d
}

// followGroups does the group edits (those of the draft the state kept was signed from, not done yet: settleNext) to
// the names in the rights, in the caller's transaction (the server's own): what each changed, in their order, for the
// audit log (an edit that changed none isn't there).
func followGroups(ctx context.Context, tx pgx.Tx, companyID string, edits []GroupEdit) ([]*groupChange, error) {
	if len(edits) == 0 {
		return nil, nil
	}
	changes := make([]*groupChange, len(edits))
	for i, e := range edits {
		changes[i] = &groupChange{From: e.From, To: e.To, Members: []string{}, Tokens: []string{}, Conns: []string{}}
	}
	// follow is a list of names as it is now: changed, and the changes it took part in
	follow := func(gs []string) ([]string, []*groupChange) {
		out, took := followNames(gs, edits)
		var cs []*groupChange
		for _, i := range took {
			cs = append(cs, changes[i])
		}
		return out, cs
	}
	type row struct {
		id     string
		groups []string
	}
	collect := func(q string) ([]row, error) {
		rows, err := tx.Query(ctx, q, companyID)
		if err != nil {
			return nil, err
		}
		return pgx.CollectRows(rows, func(r pgx.CollectableRow) (row, error) {
			var x row
			return x, r.Scan(&x.id, &x.groups)
		})
	}
	// The people's rights, then the tokens', then the SSO rules', each row locked as it is read
	// (a person's groups, and each right's of an SSO sign-in: right_groups)
	prows, err := tx.Query(ctx, `SELECT account_id::text, groups, right_groups FROM member_rights WHERE company_id = $1 ORDER BY account_id FOR UPDATE`, companyID)
	if err != nil {
		return nil, err
	}
	type person struct {
		id     string
		groups []string
		rights map[string][]string
	}
	people, err := pgx.CollectRows(prows, func(r pgx.CollectableRow) (person, error) {
		var x person
		return x, r.Scan(&x.id, &x.groups, &x.rights)
	})
	if err != nil {
		return nil, err
	}
	for _, p := range people {
		gs, took := follow(p.groups)
		for right, rgs := range p.rights {
			var t []*groupChange
			if p.rights[right], t = follow(rgs); len(t) > 0 {
				took = append(took, t...)
			}
		}
		if len(took) > 0 {
			if _, err := tx.Exec(ctx, `UPDATE member_rights SET groups = $3, right_groups = $4 WHERE account_id = $1 AND company_id = $2`,
				p.id, companyID, gs, p.rights); err != nil {
				return nil, err
			}
			for _, c := range took {
				if !slices.Contains(c.Members, p.id) {
					c.Members = append(c.Members, p.id)
				}
			}
		}
	}
	tokens, err := collect(`SELECT id::text, groups FROM api_tokens WHERE company_id = $1 AND NOT all_units ORDER BY id FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	for _, t := range tokens {
		if gs, took := follow(t.groups); len(took) > 0 {
			if _, err := tx.Exec(ctx, `UPDATE api_tokens SET groups = $2 WHERE id = $1`, t.id, gs); err != nil {
				return nil, err
			}
			for _, c := range took {
				c.Tokens = append(c.Tokens, t.id)
			}
		}
	}
	// (sso.Rule as stored, read here as JSON: package sso takes statements' rights)
	rows, err := tx.Query(ctx, `SELECT id::text, company_id IS NULL, mapping FROM sso_connections
	                            WHERE company_id = $1 OR company_id IS NULL ORDER BY id FOR UPDATE`, companyID)
	if err != nil {
		return nil, err
	}
	type conn struct {
		id      string
		owner   bool
		mapping []byte
	}
	conns, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (conn, error) {
		var c conn
		return c, r.Scan(&c.id, &c.owner, &c.mapping)
	})
	if err != nil {
		return nil, err
	}
	for _, cn := range conns {
		var rules []map[string]any
		if err := json.Unmarshal(cn.mapping, &rules); err != nil {
			return nil, err
		}
		var tookAll []*groupChange
		kept := rules[:0:0]
		for _, r := range rules {
			kept = append(kept, r)
			if company, _ := r["company"].(string); cn.owner && company != companyID {
				continue // the owner's rule for another company
			}
			units, _ := r["units"].([]any)
			var names []string
			for _, u := range units {
				if s, ok := u.(string); ok {
					names = append(names, s)
				}
			}
			gs, took := follow(names)
			if len(took) == 0 {
				continue
			}
			tookAll = append(tookAll, took...)
			// A rule for a person left with no units (its groups removed) goes: it gave units, and a person's rule
			// with none is one the connection's form refuses (a rule's rights join those of the person's others);
			// named in the entry of the removal that emptied it
			if role, _ := r["role"].(string); role == "person" && len(gs) == 0 { // (accounts.RolePerson)
				kept = kept[:len(kept)-1]
				group, _ := r["group"].(string)
				last := took[len(took)-1]
				last.Dropped = append(last.Dropped, map[string]string{"connection": cn.id, "group": group})
				continue
			}
			slices.Sort(gs) // as the connection's form keeps them
			r["units"] = gs
		}
		if len(tookAll) == 0 {
			continue
		}
		mapping, err := json.Marshal(append([]map[string]any{}, kept...), json.Deterministic(true))
		if err != nil {
			return nil, err
		}
		if _, err := tx.Exec(ctx, `UPDATE sso_connections SET mapping = $2 WHERE id = $1`, cn.id, mapping); err != nil {
			return nil, err
		}
		for _, c := range tookAll {
			if !slices.Contains(c.Conns, cn.id) {
				c.Conns = append(c.Conns, cn.id)
			}
		}
	}
	var out []*groupChange
	for _, c := range changes {
		if len(c.Members)+len(c.Tokens)+len(c.Conns) > 0 {
			out = append(out, c)
		}
	}
	return out, nil
}

package statements

import (
	"context"
	"encoding/json/v2"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/verify"
)

// The rights given by a group's name follow the group (server-core/03, decided 2026-12-29): a person's units in the
// panel (member_rights), an API token's (api_tokens) and an SSO rule's (sso_connections' mapping, the company's own
// and the owner's for the company) name groups, which the newest state resolves by name. When a state is kept, a
// group renamed in the next state it was signed from (RenameNextGroup, kept with the draft sent) takes its rights to
// its new name, and a group the state before had and this one hasn't takes its rights with it, each in the company's
// audit log; a name no state had yet (a group planned) stays, given ahead. So a name used again later, by another
// group, gets none of the old group's rights.

// Rename is a group's rename in the next state, kept with it and with the draft sent from it.
type Rename struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// MaxRenames is how many renames a next state keeps one after another: past them, only where they lead.
const MaxRenames = 100

// netRenames is renames one after another as from each first name to its last (A to B then B to C is A to C).
func netRenames(rs []Rename) []Rename {
	var out []Rename
	for _, r := range rs {
		if i := slices.IndexFunc(out, func(x Rename) bool { return strings.EqualFold(x.To, r.From) }); i >= 0 {
			out[i].To = r.To
		} else {
			out = append(out, r)
		}
	}
	return out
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

// groupChange is a group's rights moved to another name (To) or taken away (To ""), and whose.
type groupChange struct {
	From, To               string
	Members, Tokens, Conns []string
}

func (c *groupChange) details() map[string]any {
	d := map[string]any{"group": c.From, "members": c.Members, "tokens": c.Tokens, "sso_connections": c.Conns}
	if c.To != "" {
		d["to"] = c.To
	}
	return d
}

// followGroups moves the rights given by the names of the groups renamed (renames, those of the draft the state st
// was signed from) and takes away those of the groups gone, from the state before (prev; nil: none, so no name is a
// group's yet) to st, in the caller's transaction (the server's own): what changed, for the audit log.
func followGroups(ctx context.Context, tx pgx.Tx, companyID string, prev, st *verify.State, renames []Rename) ([]*groupChange, error) {
	if prev == nil {
		return nil, nil
	}
	before, after := GroupNames(prev), GroupNames(st)
	moves := map[string]string{} // the old name, in lower case: the new
	for _, r := range netRenames(renames) {
		if hasName(before, r.From) && !hasName(after, r.From) && hasName(after, r.To) && !hasName(before, r.To) {
			moves[strings.ToLower(r.From)] = r.To
		}
	}
	changes := map[string]*groupChange{} // by the old name, in lower case
	for _, g := range before {
		if k := strings.ToLower(g); !hasName(after, g) {
			changes[k] = &groupChange{From: g, To: moves[k], Members: []string{}, Tokens: []string{}, Conns: []string{}}
		}
	}
	if len(changes) == 0 {
		return nil, nil
	}
	// follow is a list of names as it is now: changed, and the changes it took part in
	follow := func(gs []string) ([]string, []*groupChange) {
		out, took := []string{}, []*groupChange{}
		for _, g := range gs {
			c := changes[strings.ToLower(g)]
			switch {
			case c == nil:
			case c.To == "":
				took = append(took, c)
				continue
			default:
				took, g = append(took, c), c.To
			}
			if !hasName(out, g) {
				out = append(out, g)
			}
		}
		return out, took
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
	people, err := collect(`SELECT account_id::text, groups FROM member_rights WHERE company_id = $1 ORDER BY account_id FOR UPDATE`)
	if err != nil {
		return nil, err
	}
	for _, p := range people {
		if gs, took := follow(p.groups); len(took) > 0 {
			if _, err := tx.Exec(ctx, `UPDATE member_rights SET groups = $3 WHERE account_id = $1 AND company_id = $2`,
				p.id, companyID, gs); err != nil {
				return nil, err
			}
			for _, c := range took {
				c.Members = append(c.Members, p.id)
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
		for _, r := range rules {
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
			slices.Sort(gs) // as the connection's form keeps them
			r["units"] = gs
			tookAll = append(tookAll, took...)
		}
		if len(tookAll) == 0 {
			continue
		}
		mapping, err := json.Marshal(rules, json.Deterministic(true))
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
	slices.SortFunc(out, func(a, b *groupChange) int { return strings.Compare(strings.ToLower(a.From), strings.ToLower(b.From)) })
	return out, nil
}

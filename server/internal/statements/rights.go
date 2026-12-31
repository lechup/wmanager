package statements

import (
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"maps"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// The rights in the panel that only the server checks (requirement 24, docs/architecture.md "People and their
// rights", decided 2026-12-01): a company's administrators may do everything in it; a person (a member who isn't
// one) sees the data of the computers of their units (the inventory, the jobs' and actions' runs) with the right
// "data", and starts the actions approved in advance there with "actions"; with "statistics" (v1.5, part 44c-3) sees
// the days people spent on them (the right "data" doesn't give it: no one sees them by a right given before). Their
// units are groups and single computers; a group's computers are those the company's newest state puts in it (its default groups too), and a
// computer the newest state doesn't list is in no one's units. Set in the panel by the company's administrators;
// not signed, since a hacked server shows its data anyway. The rights the computers check (single jobs) are the
// signed state's.

// The rights only the server checks.
const (
	RightData       = "data"
	RightActions    = "actions"
	RightStatistics = "statistics"
)

// ServerRights are the rights only the server checks, in the panel's order.
var ServerRights = []string{RightData, RightActions, RightStatistics}

// MemberRights are a person's units and rights in the panel. RightGroups names, for a right in it, the groups it is
// given over in place of Groups (an SSO sign-in's, each right with the groups of the rules that give it; decided
// 2026-12-31); the Computers count for every right. The panel's form sets none: its rights all over its units.
type MemberRights struct {
	Groups      []string
	Computers   []string
	Rights      []string
	RightGroups map[string][]string
}

// GroupsOf are the groups a right is given over.
func (mr MemberRights) GroupsOf(right string) []string {
	if gs, ok := mr.RightGroups[right]; ok {
		return gs
	}
	return mr.Groups
}

// Errors of a person's rights.
var (
	ErrNotPerson = errors.New("statements: the account is not a person of the company")
	ErrBadRights = errors.New("statements: a right, group or computer that isn't one")
)

// maxUnits is how many groups, and how many computers, a person's units hold at most.
const maxUnits = 1000

// Scope is what an account may do in a company's panel: everything (an administrator), or for each right the
// computers of its units.
type Scope struct {
	All       bool
	computers map[string]map[string]bool // right -> computer ids
}

// May says whether the scope has the right for the computer.
func (sc Scope) May(right, computer string) bool { return sc.All || sc.computers[right][computer] }

// Any says whether the scope has the right for some computer (an administrator always).
func (sc Scope) Any(right string) bool { return sc.All || len(sc.computers[right]) > 0 }

// Count is how many computers the scope has the right for (not for an administrator's, which has them all).
func (sc Scope) Count(right string) int { return len(sc.computers[right]) }

// Computers are the computers the scope has the right for, sorted; nil only for an administrator's (all of them,
// removed ones' kept rows too): a person's with none is empty, not nil.
func (sc Scope) Computers(right string) []string {
	if sc.All {
		return nil
	}
	return append([]string{}, slices.Sorted(maps.Keys(sc.computers[right]))...)
}

// scopeOf is the account's scope in the company, in a transaction that sees the company's rows.
func scopeOf(ctx context.Context, tx pgx.Tx, accountID, companyID string) (Scope, error) {
	role, err := chains.Role(ctx, tx, accountID, companyID)
	switch {
	case err != nil:
		return Scope{}, err
	case role == "":
		return Scope{}, ErrNotMember
	case role == "admin":
		return Scope{All: true}, nil
	}
	sc := Scope{computers: map[string]map[string]bool{}}
	var mr MemberRights
	err = tx.QueryRow(ctx, `SELECT groups, computers, rights, right_groups FROM member_rights WHERE account_id = $1 AND company_id = $2`,
		accountID, companyID).Scan(&mr.Groups, &mr.Computers, &mr.Rights, &mr.RightGroups)
	if errors.Is(err, pgx.ErrNoRows) || err == nil && len(mr.Rights) == 0 {
		return sc, nil
	}
	if err != nil {
		return Scope{}, err
	}
	st, err := NewestStateTx(ctx, tx, companyID)
	if err != nil || st == nil {
		return sc, err
	}
	for _, r := range mr.Rights {
		sc.computers[r] = UnitComputers(st, mr.GroupsOf(r), mr.Computers)
	}
	return sc, nil
}

// NewestStateTx is the company's newest state the server has, parsed (nil: none), in a transaction that sees the
// company's statements.
func NewestStateTx(ctx context.Context, tx pgx.Tx, companyID string) (*verify.State, error) {
	var raw []byte
	err := tx.QueryRow(ctx, `SELECT signed FROM statements WHERE company_id = $1 AND type = 'state'
	                         ORDER BY admins DESC, serial DESC LIMIT 1`, companyID).Scan(&raw)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return parsedState(raw)
}

// UnitComputers is the computers of units, as the state has them: those listed, and those of the groups (their
// default groups too, regardless of case). A computer the state doesn't list is in no unit.
func UnitComputers(st *verify.State, groups, computers []string) map[string]bool {
	in := map[string]bool{}
	for _, pc := range st.Computers {
		mine := slices.Contains(computers, pc.ID)
		for _, g := range st.ViewOf(pc.ID).Groups {
			mine = mine || slices.ContainsFunc(groups, func(u string) bool { return strings.EqualFold(u, g) })
		}
		if mine {
			in[pc.ID] = true
		}
	}
	return in
}

// ScopeOf is the account's scope in the company's panel, for one of its members.
func ScopeOf(ctx context.Context, s *store.Store, accountID, companyID string) (Scope, error) {
	var sc Scope
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		var err error
		sc, err = scopeOf(ctx, tx, accountID, companyID)
		return err
	})
	return sc, err
}

// MemberRightsOf is the rights of the company's people by account, for one of its members.
func MemberRightsOf(ctx context.Context, s *store.Store, accountID, companyID string) (map[string]MemberRights, error) {
	out := map[string]MemberRights{}
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := member(ctx, tx, accountID, companyID, false); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT r.account_id, r.groups, r.computers, r.rights, r.right_groups FROM member_rights r
		                            JOIN memberships m ON m.account_id = r.account_id AND m.company_id = r.company_id
		                            WHERE r.company_id = $1 AND m.role = 'person'`, companyID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var mr MemberRights
			if err := rows.Scan(&id, &mr.Groups, &mr.Computers, &mr.Rights, &mr.RightGroups); err != nil {
				return err
			}
			out[id] = mr
		}
		return rows.Err()
	})
	return out, err
}

// SetMemberRights sets a person's units and rights in the panel, as one of the company's administrators asks (all
// of them: a person with no right has none left); in the company's audit log.
func SetMemberRights(ctx context.Context, s *store.Store, adminID, companyID, personID string, mr MemberRights) error {
	clean := func(in []string, ok func(string) bool, fold bool) ([]string, bool) {
		out := []string{}
		for _, v := range in {
			if v = strings.TrimSpace(v); v == "" {
				continue
			}
			if !ok(v) {
				return nil, false
			}
			if !slices.ContainsFunc(out, func(o string) bool { return o == v || fold && strings.EqualFold(o, v) }) {
				out = append(out, v)
			}
		}
		return out, len(out) <= maxUnits
	}
	var ok1, ok2, ok3 bool
	mr.Rights, ok1 = clean(mr.Rights, func(r string) bool { return slices.Contains(ServerRights, r) }, false)
	mr.Groups, ok2 = clean(mr.Groups, func(g string) bool { return verify.CheckGroupName(g) == nil }, true)
	mr.Computers, ok3 = clean(mr.Computers, func(c string) bool {
		b, err := hex.DecodeString(c)
		return err == nil && len(b) == 32 && c == strings.ToLower(c)
	}, false)
	if !ok1 || !ok2 || !ok3 {
		return ErrBadRights
	}
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := member(ctx, tx, adminID, companyID, true); err != nil {
			return err
		}
		if role, err := chains.Role(ctx, tx, personID, companyID); err != nil {
			return err
		} else if role != "person" {
			return ErrNotPerson
		}
		if len(mr.Computers) > 0 {
			var n int
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM computers WHERE company_id = $1 AND id = ANY($2)`,
				companyID, mr.Computers).Scan(&n); err != nil {
				return err
			}
			if n != len(mr.Computers) {
				return ErrBadRights
			}
		}
		if _, err := tx.Exec(ctx, `INSERT INTO member_rights (account_id, company_id, groups, computers, rights)
		                           VALUES ($1, $2, $3, $4, $5)
		                           ON CONFLICT (account_id, company_id) DO UPDATE
		                           SET groups = excluded.groups, computers = excluded.computers, rights = excluded.rights, right_groups = '{}'`,
			personID, companyID, mr.Groups, mr.Computers, mr.Rights); err != nil {
			return err
		}
		_, err := audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+adminID, "member.rights",
			map[string]any{"account": personID, "rights": strings.Join(mr.Rights, ","), "groups": strings.Join(mr.Groups, ","),
				"computers": len(mr.Computers)})
		return err
	})
}

// AdminAccounts are the company's newest state's admin_account and its next state's draft's ("" for none), which no
// employee's Windows account may be (provisioning would take it over), as the server's own work reads them.
func AdminAccounts(ctx context.Context, s *store.Store, companyID string) ([]string, error) {
	var out []string
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		st, err := NewestStateTx(ctx, tx, companyID)
		if err != nil {
			return err
		}
		if st != nil {
			out = append(out, st.Settings.AdminAccount)
		}
		var body []byte
		err = tx.QueryRow(ctx, `SELECT body FROM next_states WHERE company_id = $1`, companyID).Scan(&body)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		} else if err != nil {
			return err
		}
		var d verify.StateDraft
		if err := json.Unmarshal(body, &d); err != nil {
			return err
		}
		out = append(out, d.Settings.AdminAccount)
		return nil
	})
	return out, err
}

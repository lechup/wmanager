// Package apitokens is a company's API tokens (v1.3, requirement 22; docs/v1.3.md "22 API and webhooks", decided
// 2026-12-09 and 2026-12-11): made by its administrators, each with its rights, its units, the actions it may start,
// an end at most a year away and the addresses it may come from. A token is shown once and kept as its SHA-256. It is
// a principal of its own: a request with it reads the database as the token (store.Who.Token), which only the tables
// it may read let in; what it does is in the audit log as "token:<id>".
package apitokens

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
)

// The rights a token may have.
const (
	// RightData reads the computers of its units, their inventory and its changes, their job and action runs, alerts
	// and security events; with all units, the audit log and the billing months too.
	RightData = "data"
	// RightActions lists and starts the actions approved in advance it names, on the computers of its units.
	RightActions = "actions"
	// RightRecords reads and changes the hardware records of its units' computers; with all units, every record, the
	// employees and the sites.
	RightRecords = "records"
)

// Rights are a token's rights, in the panel's order.
var Rights = []string{RightData, RightActions, RightRecords}

// Prefix starts every token; Length is a token's length (the prefix and 32 random bytes in base64).
const (
	Prefix = "wmapi_"
	Length = len(Prefix) + 43
)

// MaxLife is how far away a token's end may be.
const MaxLife = 365 * 24 * time.Hour

// Never are the actions no token starts, whatever it names: the isolation and its lifting, which only people start.
var Never = []string{statements.LostAction, statements.ReleaseAction}

// Limits of a token's lists.
const (
	MaxUnits     = 1000
	MaxAddresses = 100
)

// Spec is a token as an administrator makes it.
type Spec struct {
	Name      string
	Rights    []string
	AllUnits  bool
	Groups    []string
	Computers []string
	Actions   []string
	Addresses []netip.Prefix // IPv4 only; none: anywhere
	Expires   time.Time
}

// Token is a token as kept.
type Token struct {
	ID, CompanyID string
	Spec
	CreatedBy string // the e-mail of the administrator who made it ("" once the account is gone)
	CreatedAt time.Time
	LastUsed  *time.Time
	Uses      int64
}

// Has says whether the token has the right.
func (t Token) Has(right string) bool { return slices.Contains(t.Rights, right) }

// Actor is how the audit log names the token.
func (t Token) Actor() string { return "token:" + t.ID }

// Errors.
var (
	ErrNotAdmin = errors.New("apitokens: only the company's administrators manage its tokens")
	ErrExists   = errors.New("apitokens: the company has a token of that name")
	ErrNoToken  = errors.New("apitokens: no such token")
	ErrUnknown  = errors.New("apitokens: not a token of this server")
	ErrEnded    = errors.New("apitokens: the token has ended")
	ErrAddress  = errors.New("apitokens: the token may not come from this address")
	ErrClosed   = errors.New("apitokens: the token's company is closed")
)

// BadError is a token refused for one of its fields: "name", "rights", "units", "actions", "addresses", "expires".
type BadError struct{ Field string }

func (e *BadError) Error() string { return "apitokens: a bad " + e.Field }

// check checks a spec against the company's newest state (nil: none, so no group, computer or action), and cleans
// it: the name trimmed, the lists sorted and each once.
func (sp *Spec) check(st *verify.State, now time.Time) error {
	sp.Name = strings.TrimSpace(sp.Name)
	if n := len([]rune(sp.Name)); n < 1 || n > 100 || strings.ContainsFunc(sp.Name, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return &BadError{"name"}
	}
	sp.Rights = slices.Compact(slices.Sorted(slices.Values(sp.Rights)))
	if len(sp.Rights) == 0 || slices.ContainsFunc(sp.Rights, func(r string) bool { return !slices.Contains(Rights, r) }) {
		return &BadError{"rights"}
	}
	// The groups each once, regardless of case (as the state's are); the caller's lists stay as they were
	sp.Groups, sp.Addresses = slices.Clone(sp.Groups), slices.Clone(sp.Addresses)
	slices.SortFunc(sp.Groups, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	sp.Groups = slices.CompactFunc(sp.Groups, strings.EqualFold)
	sp.Computers = slices.Compact(slices.Sorted(slices.Values(sp.Computers)))
	if sp.AllUnits {
		sp.Groups, sp.Computers = []string{}, []string{}
	}
	if !sp.AllUnits && len(sp.Groups)+len(sp.Computers) == 0 || len(sp.Groups) > MaxUnits || len(sp.Computers) > MaxUnits {
		return &BadError{"units"}
	}
	for _, g := range sp.Groups {
		if st == nil || !slices.ContainsFunc(statements.Groups(verify.DraftOf(st)), func(x statements.Group) bool {
			return strings.EqualFold(x.Name, g)
		}) {
			return &BadError{"units"}
		}
	}
	for _, c := range sp.Computers {
		if st == nil || !slices.ContainsFunc(st.Computers, func(x verify.Computer) bool { return x.ID == c }) {
			return &BadError{"units"}
		}
	}
	sp.Actions = slices.Compact(slices.Sorted(slices.Values(sp.Actions)))
	if len(sp.Actions) > 0 && !slices.Contains(sp.Rights, RightActions) || len(sp.Actions) > MaxUnits {
		return &BadError{"actions"}
	}
	for _, a := range sp.Actions {
		if slices.Contains(Never, a) || st == nil || st.Action(a) == nil {
			return &BadError{"actions"}
		}
	}
	if len(sp.Addresses) > MaxAddresses {
		return &BadError{"addresses"}
	}
	for i, p := range sp.Addresses {
		if !p.IsValid() || !p.Addr().Is4() {
			return &BadError{"addresses"}
		}
		sp.Addresses[i] = p.Masked()
	}
	sp.Addresses = slices.CompactFunc(slices.SortedFunc(slices.Values(sp.Addresses), func(a, b netip.Prefix) int {
		return strings.Compare(a.String(), b.String())
	}), func(a, b netip.Prefix) bool { return a == b })
	if !sp.Expires.After(now) || sp.Expires.After(now.Add(MaxLife)) {
		return &BadError{"expires"}
	}
	for _, l := range []*[]string{&sp.Groups, &sp.Computers, &sp.Actions} {
		if *l == nil {
			*l = []string{}
		}
	}
	return nil
}

// admin checks that the account is one of the company's administrators.
func admin(ctx context.Context, tx pgx.Tx, accountID, companyID string) error {
	role, err := chains.Role(ctx, tx, accountID, companyID)
	if err != nil {
		return err
	}
	if role != "admin" {
		return ErrNotAdmin
	}
	return nil
}

// Hash is a token's SHA-256, as kept.
func Hash(secret string) [32]byte { return sha256.Sum256([]byte(secret)) }

// Make makes a token of the company, for one of its administrators: its secret, shown once, and its id. The token
// made is in the company's audit log (token.make), without the secret.
func Make(ctx context.Context, s *store.Store, accountID, companyID string, sp Spec, now time.Time) (secret, id string, err error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", "", err
	}
	secret = Prefix + base64.RawURLEncoding.EncodeToString(b)
	h := Hash(secret)
	now = now.UTC().Truncate(time.Microsecond)
	sp.Expires = sp.Expires.UTC().Truncate(time.Microsecond)
	err = s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		st, err := statements.NewestStateTx(ctx, tx, companyID)
		if err != nil {
			return err
		}
		if err := sp.check(st, now); err != nil {
			return err
		}
		addrs := make([]string, len(sp.Addresses))
		for i, p := range sp.Addresses {
			addrs[i] = p.String()
		}
		err = tx.QueryRow(ctx, `INSERT INTO api_tokens (company_id, name, hash, rights, all_units, groups, computers, actions,
		                                                addresses, expires, created_by, created_at)
		                        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9::cidr[], $10, $11, $12) RETURNING id`,
			companyID, sp.Name, h[:], sp.Rights, sp.AllUnits, sp.Groups, sp.Computers, sp.Actions, addrs, sp.Expires,
			accountID, now).Scan(&id)
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			return ErrExists
		}
		if err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "token.make",
			map[string]any{"token": id, "name": sp.Name, "rights": sp.Rights, "all_units": sp.AllUnits, "groups": sp.Groups,
				"computers": sp.Computers, "actions": sp.Actions, "addresses": addrs, "expires": sp.Expires.Format(time.RFC3339)})
		return err
	})
	if err != nil {
		return "", "", err
	}
	return secret, id, nil
}

const columns = `t.id, t.company_id, t.name, t.rights, t.all_units, t.groups, t.computers, t.actions, t.addresses::text[],
	t.expires, coalesce(a.email, ''), t.created_at, t.last_used, t.uses`

func scan(row pgx.Row) (Token, error) {
	var t Token
	var addrs []string
	if err := row.Scan(&t.ID, &t.CompanyID, &t.Name, &t.Rights, &t.AllUnits, &t.Groups, &t.Computers, &t.Actions, &addrs,
		&t.Expires, &t.CreatedBy, &t.CreatedAt, &t.LastUsed, &t.Uses); err != nil {
		return t, err
	}
	for _, a := range addrs {
		p, err := netip.ParsePrefix(a)
		if err != nil {
			return t, fmt.Errorf("apitokens: an address kept %q: %w", a, err)
		}
		t.Addresses = append(t.Addresses, p)
	}
	return t, nil
}

// List is the company's tokens, ended ones too, by name, for one of its administrators.
func List(ctx context.Context, s *store.Store, accountID, companyID string) ([]Token, error) {
	var out []Token
	err := s.Tx(ctx, store.Who{Account: accountID}, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT `+columns+` FROM api_tokens t LEFT JOIN accounts a ON a.id = t.created_by
		                            WHERE t.company_id = $1 ORDER BY t.name`, companyID)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			t, err := scan(rows)
			if err != nil {
				return err
			}
			out = append(out, t)
		}
		return rows.Err()
	})
	return out, err
}

// Remove removes a token of the company, for one of its administrators: it works no more. In the company's audit log
// (token.remove).
func Remove(ctx context.Context, s *store.Store, accountID, companyID, id string) error {
	return s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := admin(ctx, tx, accountID, companyID); err != nil {
			return err
		}
		var name string
		err := tx.QueryRow(ctx, `DELETE FROM api_tokens WHERE company_id = $1 AND id::text = $2 RETURNING name`, companyID, id).Scan(&name)
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNoToken
		}
		if err != nil {
			return err
		}
		_, err = audit.Append(ctx, tx, audit.CompanyChain(companyID), companyID, "account:"+accountID, "token.remove",
			map[string]any{"token": id, "name": name})
		return err
	})
}

// Authenticate is the token a request gives (the secret), coming from addr, and counts the request (its uses and the
// last one's time): ErrUnknown for none of this server's, ErrEnded for one past its end, ErrAddress for one that may
// not come from there, ErrClosed for one of a company closed.
func Authenticate(ctx context.Context, s *store.Store, secret string, addr netip.Addr, now time.Time) (Token, error) {
	if len(secret) != Length || !strings.HasPrefix(secret, Prefix) {
		return Token{}, ErrUnknown
	}
	h := Hash(secret)
	var t Token
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		var err error
		t, err = scan(tx.QueryRow(ctx, `SELECT `+columns+` FROM api_tokens t LEFT JOIN accounts a ON a.id = t.created_by
		                                 WHERE t.hash = $1`, h[:]))
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return ErrUnknown
		case err != nil:
			return err
		case !t.Expires.After(now):
			return ErrEnded
		case len(t.Addresses) > 0 && !slices.ContainsFunc(t.Addresses, func(p netip.Prefix) bool { return p.Contains(addr.Unmap()) }):
			return ErrAddress
		}
		var closed bool
		if err := tx.QueryRow(ctx, `SELECT closed_at IS NOT NULL FROM companies WHERE id = $1`, t.CompanyID).Scan(&closed); err != nil {
			return err
		}
		if closed {
			return ErrClosed
		}
		// Reads are counted, not logged one by one
		_, err = tx.Exec(ctx, `UPDATE api_tokens SET uses = uses + 1, last_used = greatest(last_used, $2) WHERE id = $1`, t.ID, now)
		return err
	})
	if err != nil {
		return Token{}, err
	}
	t.Uses++
	return t, nil
}

// Scope is the computers of the token's units, as the company's newest state has them (all of them: All).
type Scope struct {
	All       bool
	computers map[string]bool
}

// May says whether the computer is in the token's units.
func (sc Scope) May(computer string) bool { return sc.All || sc.computers[computer] }

// Computers are the computers of the units, sorted (nil for all).
func (sc Scope) Computers() []string {
	if sc.All {
		return nil
	}
	out := make([]string, 0, len(sc.computers))
	for c := range sc.computers {
		out = append(out, c)
	}
	slices.Sort(out)
	return out
}

// ScopeOf is the token's units, now (a group's computers follow the newest state).
func ScopeOf(ctx context.Context, s *store.Store, t Token) (Scope, error) {
	if t.AllUnits {
		return Scope{All: true}, nil
	}
	sc := Scope{computers: map[string]bool{}}
	err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		st, err := statements.NewestStateTx(ctx, tx, t.CompanyID)
		if err != nil || st == nil {
			return err
		}
		sc.computers = statements.UnitComputers(st, t.Groups, t.Computers)
		return nil
	})
	return sc, err
}

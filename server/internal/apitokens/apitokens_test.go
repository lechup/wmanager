package apitokens_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/apitokens"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
	"github.com/lechup/wmanager/verify"
)

type fixture struct {
	s                       *store.Store
	acme, other             string
	admin, person, outsider string
	pc1, pc2                string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	ctx := context.Background()
	f := &fixture{s: storetest.New(t), pc1: strings.Repeat("a", 64), pc2: strings.Repeat("b", 64)}
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &f.acme}, {`INSERT INTO companies (name) VALUES ('Other') RETURNING id`, &f.other},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, &f.admin},
			{`INSERT INTO accounts (email, password_hash) VALUES ('person@example.com', 'x') RETURNING id`, &f.person},
			{`INSERT INTO accounts (email, password_hash) VALUES ('outsider@example.com', 'x') RETURNING id`, &f.outsider}} {
			if err := tx.QueryRow(ctx, q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $3, 'admin'), ($2, $3, 'person'), ($4, $5, 'admin')`,
			f.admin, f.person, f.acme, f.outsider, f.other)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	f.state(t, f.acme)
	return f
}

// state keeps a state of the company, unsigned (the server reads what it keeps): OFFICE-01 in office, OFFICE-02 in
// finance, and the actions restart (office), isolate and release.
func (f *fixture) state(t *testing.T, company string) {
	t.Helper()
	zero := strings.Repeat("0", 64)
	h := sha256.Sum256([]byte("script"))
	files := map[string]string{}
	var actions []verify.Action
	for _, name := range []string{"isolate", "release", "restart"} {
		files["actions/"+name+".ps1"] = hex.EncodeToString(h[:])
		groups := []string{"office", "finance"}
		if name == "restart" {
			groups = []string{"office"}
		}
		actions = append(actions, verify.Action{Name: name, Script: "actions/" + name + ".ps1", Groups: groups, RunAs: "system",
			Params: []verify.ActionParam{}, PerHour: 3, Limit: 120})
	}
	st := verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: time.Now().UTC().Truncate(time.Second),
		Company: zero, Admins: 1, Serial: 1, Server: "https://wmanager.example", Release: zero,
		Computers: []verify.Computer{{ID: f.pc1, Name: "OFFICE-01", Groups: []string{"office"}}, {ID: f.pc2, Name: "OFFICE-02", Groups: []string{"finance"}}},
		Default:   []string{}, DefaultNew: []string{}, Files: files, Version: verify.Version{Name: "v1.3.0", Files: map[string]string{},
			Groups: map[string]verify.GroupVersion{}}, Settings: verify.DefaultSettings(), Secrets: map[string]string{}, People: []verify.Person{},
		Actions: actions}
	raw, err := verify.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verify.ParseState(raw); err != nil {
		t.Fatal(err)
	}
	signed, _ := json.Marshal(verify.Signed{Statement: raw})
	sum := sha256.Sum256(raw)
	if err := f.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), `INSERT INTO statements (company_id, hash, type, serial, admins, signed, signed_by)
		                                         VALUES ($1, $2, 'state', 1, 1, $3, 'test')`, company, sum[:], signed)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

func TestTokens(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t)
	now := time.Now()
	good := apitokens.Spec{Name: " SIEM ", Rights: []string{"actions", "data"}, Groups: []string{"Office", "office"}, Actions: []string{"restart"},
		Addresses: []netip.Prefix{netip.MustParsePrefix("203.0.113.7/24")}, Expires: now.Add(30 * 24 * time.Hour)}

	// Only the company's administrators
	for _, who := range []string{f.person, f.outsider} {
		if _, _, err := apitokens.Make(ctx, f.s, who, f.acme, good, now); !errors.Is(err, apitokens.ErrNotAdmin) {
			t.Fatalf("made by a non-administrator: %v", err)
		}
		if _, err := apitokens.List(ctx, f.s, who, f.acme); !errors.Is(err, apitokens.ErrNotAdmin) {
			t.Fatalf("listed by a non-administrator: %v", err)
		}
	}

	// Refused for a field
	for field, mod := range map[string]func(*apitokens.Spec){
		"name":      func(s *apitokens.Spec) { s.Name = "  " },
		"rights":    func(s *apitokens.Spec) { s.Rights = []string{"data", "secrets"} },
		"units":     func(s *apitokens.Spec) { s.Groups = nil },
		"actions":   func(s *apitokens.Spec) { s.Actions = []string{"isolate"} },
		"addresses": func(s *apitokens.Spec) { s.Addresses = []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")} },
		"expires":   func(s *apitokens.Spec) { s.Expires = now.Add(apitokens.MaxLife + time.Hour) },
	} {
		sp := good
		sp.Addresses = append([]netip.Prefix{}, good.Addresses...)
		mod(&sp)
		var bad *apitokens.BadError
		if _, _, err := apitokens.Make(ctx, f.s, f.admin, f.acme, sp, now); !errors.As(err, &bad) || bad.Field != field {
			t.Errorf("a bad %s: %v", field, err)
		}
	}
	for name, mod := range map[string]func(*apitokens.Spec){
		"an IPv6 address mapped": func(s *apitokens.Spec) {
			s.Addresses = []netip.Prefix{netip.MustParsePrefix("::ffff:203.0.113.0/120")}
		},
		"an unknown group":           func(s *apitokens.Spec) { s.Groups = []string{"nowhere"} },
		"an unknown computer":        func(s *apitokens.Spec) { s.Computers = []string{strings.Repeat("c", 64)} },
		"actions without the right":  func(s *apitokens.Spec) { s.Rights = []string{"data"} },
		"an action not in the state": func(s *apitokens.Spec) { s.Actions = []string{"wipe"} },
		"the isolation's lifting":    func(s *apitokens.Spec) { s.Actions = []string{"restart", "release"} },
		"an end passed":              func(s *apitokens.Spec) { s.Expires = now.Add(-time.Minute) },
	} {
		sp := good
		sp.Addresses = append([]netip.Prefix{}, good.Addresses...)
		mod(&sp)
		var bad *apitokens.BadError
		if _, _, err := apitokens.Make(ctx, f.s, f.admin, f.acme, sp, now); !errors.As(err, &bad) {
			t.Errorf("%s: %v", name, err)
		}
	}

	secret, id, err := apitokens.Make(ctx, f.s, f.admin, f.acme, good, now)
	if err != nil || len(secret) != apitokens.Length || !strings.HasPrefix(secret, "wmapi_") {
		t.Fatalf("made: %q %v", secret, err)
	}
	taken := good
	taken.Name = "siem"
	if _, _, err := apitokens.Make(ctx, f.s, f.admin, f.acme, taken, now); !errors.Is(err, apitokens.ErrExists) {
		t.Fatalf("a name taken, in other case: %v", err)
	}
	list, err := apitokens.List(ctx, f.s, f.admin, f.acme)
	if err != nil || len(list) != 1 || list[0].ID != id || list[0].Name != "SIEM" || list[0].CreatedBy != "admin@example.com" ||
		strings.Join(list[0].Rights, ",") != "actions,data" || list[0].Addresses[0].String() != "203.0.113.0/24" || list[0].Uses != 0 ||
		len(list[0].Groups) != 1 {
		t.Fatalf("the list: %+v %v", list, err)
	}
	// In the audit log, without the secret
	recs, _, err := audit.Read(ctx, f.s, store.System, audit.CompanyChain(f.acme))
	if err != nil || len(recs) != 1 || recs[0].Entry.Action != "token.make" || recs[0].Entry.Details["token"] != id ||
		strings.Contains(string(recs[0].Raw), secret[len(apitokens.Prefix):]) {
		t.Fatalf("the audit log: %+v %v", recs, err)
	}

	// Authenticated from its addresses, until its end
	in, out := netip.MustParseAddr("203.0.113.200"), netip.MustParseAddr("198.51.100.1")
	if tok, err := apitokens.Authenticate(ctx, f.s, secret, in, now); err != nil || tok.ID != id || tok.CompanyID != f.acme {
		t.Fatalf("authenticated: %+v %v", tok, err)
	}
	if _, err := apitokens.Authenticate(ctx, f.s, secret, netip.MustParseAddr("::ffff:203.0.113.200"), now); err != nil {
		t.Fatalf("an IPv4 address mapped: %v", err)
	}
	for name, c := range map[string]struct {
		secret string
		addr   netip.Addr
		at     time.Time
		want   error
	}{
		"another address": {secret, out, now, apitokens.ErrAddress},
		"another token":   {apitokens.Prefix + strings.Repeat("A", 43), in, now, apitokens.ErrUnknown},
		"not a token":     {"Bearer x", in, now, apitokens.ErrUnknown},
		"after its end":   {secret, in, good.Expires.Add(time.Second), apitokens.ErrEnded},
	} {
		if _, err := apitokens.Authenticate(ctx, f.s, c.secret, c.addr, c.at); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}

	// Its units: the office's computer
	tok := list[0]
	sc, err := apitokens.ScopeOf(ctx, f.s, tok)
	if err != nil || sc.All || !sc.May(f.pc1) || sc.May(f.pc2) || strings.Join(sc.Computers(), ",") != f.pc1 {
		t.Fatalf("its units: %+v %v", sc, err)
	}

	// Each request counted (the refused ones aren't)
	if list, _ = apitokens.List(ctx, f.s, f.admin, f.acme); list[0].Uses != 2 || list[0].LastUsed == nil {
		t.Fatalf("used: %+v", list[0])
	}

	// Removed: it works no more
	if err := apitokens.Remove(ctx, f.s, f.admin, f.acme, "00000000-0000-4000-8000-000000000000"); !errors.Is(err, apitokens.ErrNoToken) {
		t.Fatalf("no such token: %v", err)
	}
	if err := apitokens.Remove(ctx, f.s, f.person, f.acme, id); !errors.Is(err, apitokens.ErrNotAdmin) {
		t.Fatalf("removed by a person: %v", err)
	}
	if err := apitokens.Remove(ctx, f.s, f.admin, f.acme, id); err != nil {
		t.Fatal(err)
	}
	if _, err := apitokens.Authenticate(ctx, f.s, secret, in, now); !errors.Is(err, apitokens.ErrUnknown) {
		t.Fatalf("a removed token: %v", err)
	}
	if recs, _, _ = audit.Read(ctx, f.s, store.System, audit.CompanyChain(f.acme)); recs[len(recs)-1].Entry.Action != "token.remove" {
		t.Fatalf("the removal's entry: %+v", recs[len(recs)-1])
	}
}

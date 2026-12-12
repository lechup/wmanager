package sso_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/sso"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

type env struct {
	t                                 *testing.T
	s                                 *store.Store
	acme, other, admin, person, owner string
}

func setup(t *testing.T) *env {
	e := &env{t: t, s: storetest.New(t)}
	if err := e.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &e.acme},
			{`INSERT INTO companies (name) VALUES ('Other') RETURNING id`, &e.other},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, &e.admin},
			{`INSERT INTO accounts (email, password_hash) VALUES ('person@example.com', 'x') RETURNING id`, &e.person},
			{`INSERT INTO accounts (email, password_hash, is_owner) VALUES ('owner@example.com', 'x', true) RETURNING id`, &e.owner}} {
			if err := tx.QueryRow(context.Background(), q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		_, err := tx.Exec(context.Background(), `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $3, 'admin'), ($2, $3, 'person')`,
			e.admin, e.person, e.acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

// provider is an OIDC provider's discovery: its issuer its own address (and a path), as OIDC wants it.
func provider(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	var issuer string
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/realms/wm/.well-known/openid-configuration" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.MarshalWrite(w, map[string]any{"issuer": issuer, "authorization_endpoint": issuer + "/auth", "token_endpoint": issuer + "/token",
			"jwks_uri": issuer + "/certs", "id_token_signing_alg_values_supported": []string{"RS256"}})
	}))
	t.Cleanup(srv.Close)
	issuer = srv.URL + "/realms/wm"
	return srv, issuer
}

func entries(t *testing.T, s *store.Store, chain string) []string {
	t.Helper()
	recs, _, err := audit.Read(context.Background(), s, store.System, chain)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, r := range recs {
		out = append(out, r.Entry.Action+" "+string(r.Raw))
	}
	return out
}

// A company's connection: its administrators set it (the issuer's discovery read first; the secret kept, never shown,
// never audited), the mapping checked; a person sets none; the owner's maps groups to companies.
func TestConnections(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	srv, issuer := provider(t)
	client := srv.Client()
	f := sso.Form{Name: "Keycloak", Issuer: issuer, ClientID: "wmanager", ClientSecret: "s3cret-value", MFAAmr: []string{"otp", " mfa ", "otp"},
		Mapping: []sso.Rule{{Group: "wm-admins", Role: sso.RoleAdmin}, {Group: "helpdesk", Role: sso.RolePerson, Units: []string{"office", " "},
			Rights: []string{"data"}}, {}}}

	for field, mod := range map[string]func(*sso.Form){
		"name":         func(f *sso.Form) { f.Name = "" },
		"issuer":       func(f *sso.Form) { f.Issuer = "http://keycloak.example.com/realms/wm" },
		"client_id":    func(f *sso.Form) { f.ClientID = "" },
		"groups_claim": func(f *sso.Form) { f.GroupsClaim = "two words" },
		"mapping":      func(f *sso.Form) { f.Mapping = []sso.Rule{{Group: "x", Role: "root"}} },
	} {
		g := f
		mod(&g)
		var bad *sso.BadError
		if err := sso.Set(ctx, e.s, client, e.admin, e.acme, g, now); !errors.As(err, &bad) || bad.Field != field {
			t.Errorf("a bad %s: %v", field, err)
		}
	}
	// A rule naming a company, or an admin with rights: not a company's connection's
	for _, r := range []sso.Rule{{Group: "x", Role: sso.RoleAdmin, Company: e.other}, {Group: "x", Role: sso.RoleAdmin, Rights: []string{"data"}}} {
		g := f
		g.Mapping = []sso.Rule{r}
		if err := sso.Set(ctx, e.s, client, e.admin, e.acme, g, now); err == nil {
			t.Errorf("the rule %+v taken", r)
		}
	}
	// The issuer's discovery not read (another path, an issuer it doesn't name)
	g := f
	g.Issuer = srv.URL + "/realms/nope"
	var bad *sso.BadError
	if err := sso.Set(ctx, e.s, client, e.admin, e.acme, g, now); !errors.As(err, &bad) || bad.Field != "discovery" {
		t.Fatalf("no discovery: %v", err)
	}
	// No secret the first time
	g = f
	g.ClientSecret = ""
	if err := sso.Set(ctx, e.s, client, e.admin, e.acme, g, now); !errors.As(err, &bad) || bad.Field != "client_secret" {
		t.Fatalf("no secret: %v", err)
	}
	if err := sso.Set(ctx, e.s, client, e.person, e.acme, f, now); !errors.Is(err, sso.ErrNotAdmin) {
		t.Fatalf("a person: %v", err)
	}
	if err := sso.Set(ctx, e.s, client, e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	c, _, err := sso.Get(ctx, e.s, e.admin, e.acme)
	if err != nil || c == nil || c.GroupsClaim != "groups" || strings.Join(c.MFAAmr, ",") != "mfa,otp" || len(c.Mapping) != 2 ||
		strings.Join(c.Mapping[1].Units, ",") != "office" {
		t.Fatalf("the connection: %+v %v", c, err)
	}
	// Set again without its secret: kept
	g = f
	g.ClientSecret, g.Name = "", "Keycloak 2"
	if err := sso.Set(ctx, e.s, client, e.admin, e.acme, g, now); err != nil {
		t.Fatal(err)
	}
	var secret string
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT client_secret FROM sso_connections WHERE company_id = $1`, e.acme).Scan(&secret)
	}); err != nil || secret != "s3cret-value" {
		t.Fatalf("the secret kept: %q %v", secret, err)
	}
	for _, en := range entries(t, e.s, audit.CompanyChain(e.acme)) {
		if strings.Contains(en, "s3cret") {
			t.Fatalf("the secret in the audit log: %s", en)
		}
	}

	// The owner's: its rules name companies; a company's administrator sets none
	o := f
	o.Mapping = []sso.Rule{{Group: "team", Company: e.acme, Role: sso.RoleAdmin}, {Group: "team", Company: e.other, Role: sso.RolePerson}}
	if err := sso.Set(ctx, e.s, client, e.admin, "", o, now); !errors.Is(err, sso.ErrNotOwner) {
		t.Fatalf("an administrator's owner connection: %v", err)
	}
	o.Mapping = append(o.Mapping, sso.Rule{Group: "x", Role: sso.RoleAdmin})
	if err := sso.Set(ctx, e.s, client, e.owner, "", o, now); err == nil {
		t.Fatal("a rule without its company taken")
	}
	o.Mapping = o.Mapping[:2]
	if err := sso.Set(ctx, e.s, client, e.owner, "", o, now); err != nil {
		t.Fatal(err)
	}
	if oc, _, err := sso.Get(ctx, e.s, e.owner, ""); err != nil || oc == nil || oc.CompanyID != "" || len(oc.Mapping) != 2 {
		t.Fatalf("the owner's: %+v %v", oc, err)
	}
	if es := entries(t, e.s, audit.ServerChain); len(es) == 0 || !strings.HasPrefix(es[len(es)-1], "sso.connection.set") {
		t.Fatalf("the server's audit log: %v", es)
	}
}

// The domains: a company asks, the owner approves (in the company's audit log too); one connection's each; the owner's
// own approved as asked; removed with the connection.
func TestDomains(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	srv, issuer := provider(t)
	f := sso.Form{Name: "IdP", Issuer: issuer, ClientID: "c", ClientSecret: "s"}
	if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, "acme.example", now); !errors.Is(err, sso.ErrNoConnection) {
		t.Fatalf("no connection: %v", err)
	}
	if err := sso.Set(ctx, e.s, srv.Client(), e.admin, e.acme, f, now); err != nil {
		t.Fatal(err)
	}
	if err := sso.Set(ctx, e.s, srv.Client(), e.owner, "", f, now); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"localhost", "acme..example", "-acme.example", "acme.example/x", "ąćme.example"} {
		var bad *sso.BadError
		if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, d, now); !errors.As(err, &bad) {
			t.Errorf("the domain %q: %v", d, err)
		}
	}
	if err := sso.AskDomain(ctx, e.s, e.admin, e.acme, " @Acme.Example ", now); err != nil {
		t.Fatal(err)
	}
	if err := sso.AskDomain(ctx, e.s, e.owner, "", "acme.example", now); !errors.Is(err, sso.ErrTaken) {
		t.Fatalf("taken: %v", err)
	}
	if err := sso.AskDomain(ctx, e.s, e.owner, "", "msp.example", now); err != nil {
		t.Fatal(err)
	}
	if _, err := sso.AllDomains(ctx, e.s, e.admin); !errors.Is(err, sso.ErrNotOwner) {
		t.Fatalf("an administrator's list: %v", err)
	}
	ds, err := sso.AllDomains(ctx, e.s, e.owner)
	if err != nil || len(ds) != 2 || ds[0].Domain != "acme.example" || ds[0].ApprovedAt != nil || ds[0].CompanyName != "Acme" ||
		ds[1].ApprovedAt == nil || ds[1].CompanyID != "" {
		t.Fatalf("the domains: %+v %v", ds, err)
	}
	if err := sso.Approve(ctx, e.s, e.admin, "acme.example", now); !errors.Is(err, sso.ErrNotOwner) {
		t.Fatalf("an administrator's approval: %v", err)
	}
	if err := sso.Approve(ctx, e.s, e.owner, "acme.example", now); err != nil {
		t.Fatal(err)
	}
	if err := sso.Approve(ctx, e.s, e.owner, "acme.example", now); !errors.Is(err, sso.ErrNone) {
		t.Fatalf("approved twice: %v", err)
	}
	if es := entries(t, e.s, audit.CompanyChain(e.acme)); !strings.HasPrefix(es[len(es)-1], "sso.domain.approve") {
		t.Fatalf("the company's audit log: %v", es)
	}
	if err := sso.RemoveDomain(ctx, e.s, e.admin, e.acme, "msp.example"); !errors.Is(err, sso.ErrNone) {
		t.Fatalf("another connection's domain removed: %v", err)
	}
	if err := sso.Remove(ctx, e.s, e.admin, e.acme); err != nil {
		t.Fatal(err)
	}
	if ds, _ := sso.AllDomains(ctx, e.s, e.owner); len(ds) != 1 || ds[0].Domain != "msp.example" {
		t.Fatalf("after the connection removed: %+v", ds)
	}
}

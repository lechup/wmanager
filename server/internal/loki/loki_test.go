package loki_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/loki"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// A company's own Loki (decided 2026-12-01): checked as typed, kept by an administrator only and only once the test
// line went through (with its user and token, no tenant), shown without its token, where the logs go instead of the
// server's; forgotten again; both in the audit log, without the token.
func TestOwnLoki(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	owner, _ := accounts.CreateAccount(ctx, s, accounts.SystemActor, "owner@example.com", "Owner", "a long enough password", true)
	by := accounts.Actor{AccountID: owner}
	company, _ := accounts.CreateCompany(ctx, s, by, "Acme")
	member := func(email, role string) string {
		id, err := accounts.CreateAccount(ctx, s, accounts.SystemActor, email, "P", "a long enough password", false)
		if err != nil {
			t.Fatal(err)
		}
		if err := accounts.AddMember(ctx, s, by, company, id, role); err != nil {
			t.Fatal(err)
		}
		return id
	}
	admin, person := member("admin@example.com", "admin"), member("person@example.com", "person")

	for in, want := range map[string]string{
		"https://logs-prod-012.grafana.net":              "https://logs-prod-012.grafana.net",
		" https://logs.example.com/ ":                    "https://logs.example.com",
		"https://logs.example.com:3100/loki/api/v1/push": "https://logs.example.com:3100",
		"http://logs.example.com":                        "",
		"https://user:pw@logs.example.com":               "",
		"https://logs.example.com?x=1":                   "",
		"logs.example.com":                               "",
	} {
		got, err := loki.CheckOwn(in, "123", "token")
		if want == "" && !errors.Is(err, loki.ErrBadOwn) || want != "" && (err != nil || got != want) {
			t.Errorf("%q: %q %v", in, got, err)
		}
	}
	for _, c := range [][2]string{{"", "t"}, {"1", ""}, {"1 2", "t"}, {"1", "a\nb"}} {
		if _, err := loki.CheckOwn("https://logs.example.com", c[0], c[1]); !errors.Is(err, loki.ErrBadOwn) {
			t.Errorf("user %q token %q taken", c[0], c[1])
		}
	}

	var mu sync.Mutex
	answer := http.StatusUnauthorized
	var seen []string
	cloud := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, token, _ := r.BasicAuth()
		mu.Lock()
		defer mu.Unlock()
		seen = append(seen, r.URL.Path+" "+user+":"+token+" tenant="+r.Header.Get("X-Scope-OrgID"))
		if answer != http.StatusNoContent {
			http.Error(w, "invalid token", answer)
			return
		}
		w.WriteHeader(answer)
	}))
	defer cloud.Close()
	now := time.Now()

	if err := loki.SetOwn(ctx, s, cloud.Client(), person, company, cloud.URL, "123", "glc_x", now); !errors.Is(err, loki.ErrNotAdmin) {
		t.Fatalf("a person sets it: %v", err)
	}
	if err := loki.SetOwn(ctx, s, cloud.Client(), admin, company, cloud.URL, "123", "glc_wrong", now); !errors.Is(err, loki.ErrTest) ||
		!strings.Contains(err.Error(), "401") {
		t.Fatalf("a test line refused: %v", err)
	}
	if o, err := loki.OwnOf(ctx, s, admin, company); err != nil || o != nil {
		t.Fatalf("kept after a refused test line: %+v %v", o, err)
	}
	mu.Lock()
	answer = http.StatusNoContent
	mu.Unlock()
	if err := loki.SetOwn(ctx, s, cloud.Client(), admin, company, cloud.URL+"/", "123", "glc_right", now); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if last := seen[len(seen)-1]; last != "/loki/api/v1/push 123:glc_right tenant=" {
		t.Fatalf("the test line: %q", last)
	}
	mu.Unlock()
	o, err := loki.OwnOf(ctx, s, admin, company)
	if err != nil || o == nil || o.URL != cloud.URL || o.User != "123" {
		t.Fatalf("its own Loki as shown: %+v %v", o, err)
	}
	if _, err := loki.OwnOf(ctx, s, person, company); !errors.Is(err, loki.ErrNotAdmin) {
		t.Fatalf("a person reads it: %v", err)
	}
	if tg, ok, err := loki.TargetOf(ctx, s, company, "http://loki:3100"); err != nil || !ok ||
		tg != (loki.Target{URL: cloud.URL, User: "123", Token: "glc_right"}) {
		t.Fatalf("where the logs go: %+v %v %v", tg, ok, err)
	}

	if err := loki.ClearOwn(ctx, s, person, company); !errors.Is(err, loki.ErrNotAdmin) {
		t.Fatalf("a person clears it: %v", err)
	}
	if err := loki.ClearOwn(ctx, s, admin, company); err != nil {
		t.Fatal(err)
	}
	if tg, ok, err := loki.TargetOf(ctx, s, company, "http://loki:3100"); err != nil || !ok || tg != (loki.Target{URL: "http://loki:3100", Tenant: company}) {
		t.Fatalf("the server's again: %+v %v %v", tg, ok, err)
	}
	if _, ok, err := loki.TargetOf(ctx, s, company, ""); err != nil || ok {
		t.Fatalf("nowhere: %v %v", ok, err)
	}

	_, _, recs, err := audit.Check(ctx, s, store.Who{Account: admin}, audit.CompanyChain(company), nil)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, r := range recs {
		actions = append(actions, r.Entry.Action)
		for _, v := range r.Entry.Details {
			if s, _ := v.(string); strings.Contains(s, "glc_") {
				t.Fatal("the token in the audit log")
			}
		}
	}
	if j := strings.Join(actions, ","); !strings.Contains(j, "loki.set,loki.cleared") || strings.Count(j, "loki.set") != 1 {
		t.Fatalf("the audit log: %s", j)
	}
}

package apiv1

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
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

type env struct {
	t           *testing.T
	s           *store.Store
	srv         *httptest.Server
	acme, other string
	admin       string
	pc1, pc2    string // OFFICE-01 in office, OFFICE-02 in finance
	pcOther     string
	addr        string // the client's address the API sees
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if err := e.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), sql, args...)
		return err
	}); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
}

func setup(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	e := &env{t: t, s: storetest.New(t), pc1: strings.Repeat("a", 64), pc2: strings.Repeat("b", 64), pcOther: strings.Repeat("c", 64),
		addr: "203.0.113.9"}
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, q := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &e.acme}, {`INSERT INTO companies (name) VALUES ('Other') RETURNING id`, &e.other},
			{`INSERT INTO accounts (email, password_hash) VALUES ('admin@example.com', 'x') RETURNING id`, &e.admin}} {
			if err := tx.QueryRow(ctx, q.sql).Scan(q.to); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, 'admin')`, e.admin, e.acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.state()
	now := time.Now().Add(-time.Minute) // older than Settle: listed
	for _, pc := range []struct{ id, company, name string }{{e.pc1, e.acme, "OFFICE-01"}, {e.pc2, e.acme, "OFFICE-02"}, {e.pcOther, e.other, "OTHER-01"}} {
		e.exec(`INSERT INTO computers (id, company_id, public_key, name, last_contact) VALUES ($1, $2, '\x00', $3, $4)`, pc.id, pc.company, pc.name, now)
		e.exec(`INSERT INTO inventories (computer_id, company_id, first_at, reported_at, said_at, inventory, now, errors)
		        VALUES ($1, $2, $3, $3, $3, '{"os": {"name": "Windows 11"}}', '{}', '{}')`, pc.id, pc.company, now)
		e.exec(`INSERT INTO inventory_changes (computer_id, company_id, at, path, kind, old, new) VALUES ($1, $2, $3, '{os,name}', 'changed', '"Windows 10"', '"Windows 11"'),
		        ($1, $2, $3, '{disk}', 'added', NULL, '{"size": 1}')`, pc.id, pc.company, now)
		e.exec(`INSERT INTO job_runs (company_id, job, computer_id, status, expires, ended_at, output, script) VALUES ($1, 'j1', $2, 'done', $3, $3, 'hello', $4)`,
			pc.company, pc.id, now, make([]byte, 32))
		e.exec(`INSERT INTO action_runs (company_id, id, computer_id, action, params, requested_at, expires, status) VALUES ($1, $2, $3, 'restart', '{"delay": "5"}', $4, $4, 'waiting')`,
			pc.company, pc.id[:32], pc.id, now)
		e.exec(`INSERT INTO alerts (company_id, computer_id, computer_name, kind, started_at) VALUES ($1, $2, $3, 'offline', $4)`, pc.company, pc.id, pc.name, now)
		e.exec(`INSERT INTO security_events (company_id, computer_id, computer_name, kind, at, log, event_id, record, fields, received_at)
		        VALUES ($1, $2, $3, 'usb', $4, 'System', 1006, 1, '{"device": "x"}', $4)`, pc.company, pc.id, pc.name, now)
		e.exec(`INSERT INTO records (company_id, computer_id, serial, set_at) VALUES ($1, $2, $3, $4)`, pc.company, pc.id, "SN-"+pc.name, now)
	}
	e.exec(`INSERT INTO records (company_id, serial, set_at) VALUES ($1, 'SN-SPARE', now())`, e.acme)
	// An alert of a computer removed since (none), and one too new to list yet
	e.exec(`INSERT INTO alerts (company_id, computer_id, computer_name, kind, started_at, ended_at) VALUES ($1, NULL, 'GONE-01', 'offline', $2, $2),
	        ($1, $3, 'OFFICE-01', 'disk', now(), NULL)`, e.acme, now, e.pc1)
	// A network's (v1.4): a token of all the units' only
	e.exec(`WITH n AS (INSERT INTO networks (company_id, subnet, gateway_mac, name, first_seen, last_seen)
	                   VALUES ($1, '192.168.10.0/24', '00:16:3e:77:00:01', 'Office', $2, $2) RETURNING id)
	        INSERT INTO alerts (company_id, computer_name, network_id, network_name, device_name, kind, subject, started_at)
	        SELECT $1, '', id, 'Office', 'Printer', 'device', 'x', $2 FROM n`, e.acme, now)
	e.exec(`INSERT INTO sites (company_id, name) VALUES ($1, 'HQ'), ($2, 'Elsewhere')`, e.acme, e.other)
	e.exec(`INSERT INTO employees (company_id, name, email, created_at) VALUES ($1, 'Ewa', 'ewa@example.com', now()), ($2, 'Jan', '', now())`, e.acme, e.other)
	e.exec(`INSERT INTO billing_counts (company_id, company_name, month, kind, n) VALUES ($1, 'Acme', '2026-12-01', 'computers', 2)`, e.acme)
	e.exec(`INSERT INTO billing_computers (company_id, month, computer_id, computer_name, first_at) VALUES ($1, '2026-12-01', $2, 'OFFICE-01', now())`, e.acme, e.pc1)
	for _, c := range []string{e.acme, e.other} {
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			_, err := audit.Append(ctx, tx, audit.CompanyChain(c), c, "system", "test.event", nil)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	a := &API{Store: e.s, ClientAddr: func(*http.Request) string { return e.addr }}
	e.srv = httptest.NewServer(a.Handler())
	t.Cleanup(e.srv.Close)
	return e
}

// state keeps Acme's state, unsigned (the server reads what it keeps): OFFICE-01 in office, OFFICE-02 in finance, the
// action restart for office.
func (e *env) state() {
	e.t.Helper()
	zero := strings.Repeat("0", 64)
	h := sha256.Sum256([]byte("script"))
	st := verify.State{Format: verify.Format, Type: verify.TypeState, SignedAt: time.Now().UTC().Truncate(time.Second),
		Company: zero, Admins: 1, Serial: 1, Server: "https://wmanager.example", Release: zero,
		Computers: []verify.Computer{{ID: e.pc1, Name: "OFFICE-01", Groups: []string{"office"}}, {ID: e.pc2, Name: "OFFICE-02", Groups: []string{"finance"}}},
		Default:   []string{}, DefaultNew: []string{}, Files: map[string]string{"actions/restart.ps1": hex.EncodeToString(h[:])},
		Version: verify.Version{Name: "v1.3.0", Files: map[string]string{}, Groups: map[string]verify.GroupVersion{}}, Settings: verify.DefaultSettings(),
		Secrets: map[string]string{}, People: []verify.Person{},
		Actions: []verify.Action{{Name: "restart", Script: "actions/restart.ps1", Groups: []string{"office"}, RunAs: "system",
			Params: []verify.ActionParam{}, PerHour: 3, Limit: 120}}}
	raw, err := verify.Marshal(st)
	if err != nil {
		e.t.Fatal(err)
	}
	signed, _ := json.Marshal(verify.Signed{Statement: raw})
	sum := sha256.Sum256(raw)
	e.exec(`INSERT INTO statements (company_id, hash, type, serial, admins, signed, signed_by) VALUES ($1, $2, 'state', 1, 1, $3, 'test')`,
		e.acme, sum[:], signed)
}

func (e *env) token(sp apitokens.Spec) string {
	e.t.Helper()
	if sp.Expires.IsZero() {
		sp.Expires = time.Now().Add(24 * time.Hour)
	}
	secret, _, err := apitokens.Make(context.Background(), e.s, e.admin, e.acme, sp, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return secret
}

func (e *env) get(secret, path string, v any) int {
	e.t.Helper()
	req, _ := http.NewRequest(http.MethodGet, e.srv.URL+Prefix+path, nil)
	if secret != "" {
		req.Header.Set("Authorization", "Bearer "+secret)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if v != nil {
		if err := json.UnmarshalRead(resp.Body, v); err != nil {
			e.t.Fatalf("%s: %v", path, err)
		}
	}
	return resp.StatusCode
}

type items[T any] struct {
	Items []T    `json:"items"`
	Next  string `json:"next"`
}

func TestReads(t *testing.T) {
	e := setup(t)
	office := e.token(apitokens.Spec{Name: "office", Rights: []string{"data", "actions"}, Groups: []string{"office"}, Actions: []string{"restart"}})
	all := e.token(apitokens.Spec{Name: "all", Rights: []string{"data", "records"}, AllUnits: true})
	finance := e.token(apitokens.Spec{Name: "finance", Rights: []string{"records"}, Computers: []string{e.pc2}})

	// The token itself
	var tok tokenOut
	if code := e.get(office, "token", &tok); code != http.StatusOK || tok.Name != "office" || tok.Company.Name != "Acme" || tok.AllUnits {
		t.Fatalf("the token: %d %+v", code, tok)
	}

	// The computers of its units only, with their groups
	var pcs items[computerOut]
	if code := e.get(office, "computers", &pcs); code != http.StatusOK || len(pcs.Items) != 1 || pcs.Items[0].ID != e.pc1 ||
		strings.Join(pcs.Items[0].Groups, ",") != "office" || pcs.Items[0].LastContact == nil {
		t.Fatalf("the office's computers: %d %+v", code, pcs)
	}
	if code := e.get(all, "computers", &pcs); code != http.StatusOK || len(pcs.Items) != 2 {
		t.Fatalf("all computers: %d %+v", code, pcs)
	}
	// A page just full is the last: no next
	var full items[computerOut]
	if code := e.get(all, "computers?limit=2", &full); code != http.StatusOK || len(full.Items) != 2 || full.Next != "" {
		t.Fatalf("a full last page: %d %+v", code, full)
	}
	for _, path := range []string{"computers/" + e.pc2, "computers/" + e.pc2 + "/inventory", "computers/" + e.pcOther, "computers/x/changes",
		"job-runs?computer=" + e.pc2} {
		if code := e.get(office, path, nil); code != http.StatusNotFound {
			t.Errorf("%s outside the units: %d", path, code)
		}
	}
	var inv inventoryOut
	if code := e.get(office, "computers/"+e.pc1+"/inventory", &inv); code != http.StatusOK || !strings.Contains(string(inv.Inventory), "Windows 11") {
		t.Fatalf("the inventory: %d %+v", code, inv)
	}
	// Paged
	var ch items[changeOut]
	if code := e.get(office, "computers/"+e.pc1+"/changes?limit=1", &ch); code != http.StatusOK || len(ch.Items) != 1 || ch.Next == "" ||
		ch.Items[0].Kind != "changed" {
		t.Fatalf("the first page: %d %+v", code, ch)
	}
	next := ch.Next
	ch = items[changeOut]{}
	if code := e.get(office, "computers/"+e.pc1+"/changes?limit=1&cursor="+url.QueryEscape(next), &ch); code != http.StatusOK ||
		len(ch.Items) != 1 || ch.Items[0].Kind != "added" || string(ch.Items[0].New) != `{"size":1}` && string(ch.Items[0].New) != `{"size": 1}` {
		t.Fatalf("the second page: %d %+v", code, ch)
	}
	if ch.Next != "" {
		t.Fatalf("the last page has a next: %+v", ch)
	}
	for _, q := range []string{"?limit=0", "?limit=1001", "?cursor=***", "?cursor=" + url.QueryEscape("eA")} {
		if code := e.get(office, "computers/"+e.pc1+"/changes"+q, nil); code != http.StatusBadRequest {
			t.Errorf("a bad page %s: %d", q, code)
		}
	}

	// Runs, alerts, events: its units' only
	for _, path := range []string{"job-runs", "action-runs", "alerts", "events"} {
		var l items[map[string]any]
		if code := e.get(office, path, &l); code != http.StatusOK || len(l.Items) != 1 || l.Items[0]["computer"] != e.pc1 {
			t.Errorf("%s: %d %+v", path, code, l)
		}
		want := 2
		if path == "alerts" {
			want = 4 // the removed computer's too, with none, and the network's
		}
		if code := e.get(all, path, &l); code != http.StatusOK || len(l.Items) != want {
			t.Errorf("all %s: %d %+v", path, code, l)
		}
		if path == "alerts" && (l.Items[3]["network_name"] != "Office" || l.Items[3]["device_name"] != "Printer" || l.Items[3]["computer"] != "" ||
			l.Items[0]["network"] != nil) {
			t.Errorf("a network's alert: %+v", l.Items)
		}
	}
	var runs items[runOut]
	if e.get(office, "job-runs", &runs); runs.Items[0].Output != "hello" || runs.Items[0].Job != "j1" {
		t.Errorf("a job's run: %+v", runs.Items[0])
	}

	// The audit log and the billing: with all units only
	if code := e.get(office, "audit", nil); code != http.StatusForbidden {
		t.Errorf("the audit log of a token of a group: %d", code)
	}
	var au auditOut
	// (its entry, and the three tokens made)
	if code := e.get(all, "audit", &au); code != http.StatusOK || au.Head == nil || au.Head.Seq != 4 || len(au.Items) != 4 ||
		!strings.Contains(string(au.Items[0].Entry), `"chain":"company:`+e.acme) || au.Items[3].Hash != au.Head.Hash {
		t.Fatalf("the audit log: %d %+v", code, au)
	}
	var bill billingOut
	if code := e.get(all, "billing/2026-12", &bill); code != http.StatusOK || bill.Counts["computers"] != 2 || len(bill.Computers) != 1 {
		t.Fatalf("the billing: %d %+v", code, bill)
	}
	if code := e.get(all, "billing/december", nil); code != http.StatusBadRequest {
		t.Errorf("a month that isn't one: %d", code)
	}

	// The records: its units' computers' (with all units: every record, the employees and the sites)
	var recs items[recordOut]
	if code := e.get(finance, "records", &recs); code != http.StatusOK || len(recs.Items) != 1 || recs.Items[0].Serial != "SN-OFFICE-02" {
		t.Fatalf("finance's records: %d %+v", code, recs)
	}
	if code := e.get(all, "records", &recs); code != http.StatusOK || len(recs.Items) != 3 {
		t.Fatalf("all records: %d %+v", code, recs)
	}
	if code := e.get(finance, "employees", nil); code != http.StatusForbidden {
		t.Errorf("the employees, to a token of a computer: %d", code)
	}
	var emps items[employeeOut]
	if code := e.get(all, "employees", &emps); code != http.StatusOK || len(emps.Items) != 1 || emps.Items[0].Email != "ewa@example.com" {
		t.Fatalf("the employees: %d %+v", code, emps)
	}
	var sites items[siteOut]
	if code := e.get(all, "sites", &sites); code != http.StatusOK || len(sites.Items) != 1 || sites.Items[0].Name != "HQ" {
		t.Fatalf("the sites: %d %+v", code, sites)
	}

	// The actions it may start, with the computers of its units that run each
	var acts items[actionOut]
	if code := e.get(office, "actions", &acts); code != http.StatusOK || len(acts.Items) != 1 || acts.Items[0].Name != "restart" ||
		strings.Join(acts.Items[0].Computers, ",") != e.pc1 {
		t.Fatalf("the actions: %d %+v", code, acts)
	}

	// Rights
	for tok, paths := range map[string][]string{all: {"actions"}, finance: {"computers", "job-runs", "billing/2026-12"}, office: {"records", "sites"}} {
		for _, p := range paths {
			if code := e.get(tok, p, nil); code != http.StatusForbidden {
				t.Errorf("%s without the right: %d", p, code)
			}
		}
	}
}

func TestAuthentication(t *testing.T) {
	e := setup(t)
	near := e.token(apitokens.Spec{Name: "near", Rights: []string{"data"}, AllUnits: true,
		Addresses: []netip.Prefix{netip.MustParsePrefix("203.0.113.0/24")}})
	if code := e.get("", "token", nil); code != http.StatusUnauthorized {
		t.Errorf("no token: %d", code)
	}
	if code := e.get("wmapi_"+strings.Repeat("x", 43), "token", nil); code != http.StatusUnauthorized {
		t.Errorf("an unknown token: %d", code)
	}
	if code := e.get(near, "token", nil); code != http.StatusOK {
		t.Errorf("from its addresses: %d", code)
	}
	e.addr = "198.51.100.1"
	if code := e.get(near, "token", nil); code != http.StatusForbidden {
		t.Errorf("from another address: %d", code)
	}
	e.addr = "203.0.113.9"
	if code := e.get(near, "nothing", nil); code != http.StatusNotFound {
		t.Errorf("no such call: %d", code)
	}
	// Its company closed (v1.3, requirement 26c): refused; as before once opened again
	e.exec(`UPDATE companies SET removal_announced_at = now(), removal_close_on = (now() AT TIME ZONE 'UTC')::date WHERE id = $1`, e.acme)
	e.exec(`UPDATE companies SET closed_at = now() WHERE id = $1`, e.acme)
	if code := e.get(near, "token", nil); code != http.StatusForbidden {
		t.Errorf("its company closed: %d", code)
	}
	e.exec(`UPDATE companies SET closed_at = NULL, removal_announced_at = NULL, removal_close_on = NULL WHERE id = $1`, e.acme)
	if code := e.get(near, "token", nil); code != http.StatusOK {
		t.Errorf("its company opened again: %d", code)
	}
	// Ended
	e.exec(`UPDATE api_tokens SET expires = now() - interval '1 second' WHERE name = 'near'`)
	if code := e.get(near, "token", nil); code != http.StatusUnauthorized {
		t.Errorf("an ended token: %d", code)
	}
}

func TestRateAndCount(t *testing.T) {
	e := setup(t)
	a := &API{Store: e.s}
	now := time.Date(2026, 12, 11, 12, 0, 30, 0, time.UTC)
	for i := range RatePerMinute {
		if _, ok := a.take("t1", now); !ok {
			t.Fatalf("request %d refused", i+1)
		}
	}
	if wait, ok := a.take("t1", now); ok || wait != 30*time.Second {
		t.Fatalf("one too many: %v %v", wait, ok)
	}
	if _, ok := a.take("t2", now); !ok {
		t.Fatal("another token held back")
	}
	if _, ok := a.take("t1", now.Add(30*time.Second)); !ok {
		t.Fatal("the next minute held back")
	}

	// Each request counted
	secret := e.token(apitokens.Spec{Name: "counted", Rights: []string{"data"}, AllUnits: true})
	for range 3 {
		e.get(secret, "token", nil)
	}
	var uses int64
	if err := e.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT uses FROM api_tokens WHERE name = 'counted'`).Scan(&uses)
	}); err != nil || uses != 3 {
		t.Fatalf("counted: %d %v", uses, err)
	}

}

// The windows of minutes past are dropped once a minute, not at each request past a thousand of them.
func TestSweepOnce(t *testing.T) {
	a := &API{}
	now := time.Date(2026, 12, 11, 12, 0, 30, 0, time.UTC)
	for i := range 5000 {
		a.take(strconv.Itoa(i), now)
	}
	if len(a.windows) != 5000 || a.swept != now.Unix()/60 {
		t.Fatalf("%d windows, swept at minute %d", len(a.windows), a.swept)
	}
	a.take("next", now.Add(time.Minute))
	if len(a.windows) != 1 {
		t.Fatalf("%d windows the next minute, want its own only", len(a.windows))
	}
}

// A token the server knows but doesn't take (ended, from an address it may not come from, of a closed company) counts
// as the token's, not as the address's: past FailsPerMinute of them a minute, 429 before the database is asked, from
// any address (from an address it may not come from: that one only); another token from the same address is taken,
// and the token's own requests (its client's, at the right address) aren't used up.
func TestTokensNotTaken(t *testing.T) {
	e := setup(t)
	spec := func(name string) apitokens.Spec {
		return apitokens.Spec{Name: name, Rights: []string{"data"}, AllUnits: true}
	}
	ending := spec("ending")
	ending.Expires = time.Now().Add(time.Hour)
	fenced := spec("fenced")
	fenced.Addresses = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	ended, elsewhere, closed := e.token(ending), e.token(fenced), e.token(spec("closed"))
	good := e.token(spec("good"))
	minute := time.Now().Truncate(time.Minute).Add(30 * time.Second) // (all of a case's requests in one window)
	for _, c := range []struct {
		name, secret string
		clock        time.Time
		code         int
		before       func()
		// another address: past the limit there too (429), or not (the token's own answer there)
		other     string
		otherCode int
	}{
		{"ended", ended, minute.Add(2 * time.Hour), http.StatusUnauthorized, nil, "203.0.113.9", http.StatusTooManyRequests},
		{"from an address it may not come from", elsewhere, minute, http.StatusForbidden, nil, "192.0.2.5", http.StatusOK},
		{"of a closed company", closed, minute, http.StatusForbidden, func() {
			e.exec(`UPDATE companies SET removal_announced_at = now(), removal_close_on = (now() AT TIME ZONE 'UTC')::date WHERE id = $1`, e.acme)
			e.exec(`UPDATE companies SET closed_at = now() WHERE id = $1`, e.acme)
		}, "203.0.113.9", http.StatusTooManyRequests},
	} {
		if c.before != nil {
			c.before()
		}
		addr := "198.51.100.7"
		a := &API{Store: e.s, ClientAddr: func(*http.Request) string { return addr },
			Now: func() time.Time { return c.clock }}
		h := a.Handler()
		get := func(secret string) int {
			t.Helper()
			req := httptest.NewRequest(http.MethodGet, Prefix+"token", nil)
			req.Header.Set("Authorization", "Bearer "+secret)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			return rec.Code
		}
		for i := range FailsPerMinute {
			if code := get(c.secret); code != c.code {
				t.Fatalf("%s, request %d: %d, want %d", c.name, i+1, code, c.code)
			}
		}
		if len(a.windows) != 0 || len(a.fails) != 0 || len(a.refused) != 1 {
			t.Fatalf("%s: %d tokens' windows, %d addresses', %d refused", c.name, len(a.windows), len(a.fails), len(a.refused))
		}
		db := a.Store
		a.Store = nil // past the limit: refused without the database (none to ask)
		if code := get(c.secret); code != http.StatusTooManyRequests {
			t.Fatalf("%s, past the limit: %d, want 429", c.name, code)
		}
		if c.otherCode == http.StatusTooManyRequests {
			addr = c.other
			if code := get(c.secret); code != http.StatusTooManyRequests {
				t.Fatalf("%s, past the limit, from another address: %d, want 429", c.name, code)
			}
			addr = "198.51.100.7"
		}
		a.Store = db
		if c.otherCode == http.StatusOK {
			addr = c.other
			if code := get(c.secret); code != http.StatusOK {
				t.Fatalf("%s, from its own address: %d", c.name, code)
			}
			addr = "198.51.100.7"
		}
		// Another token from the same address: taken (the company closed, none of its tokens is)
		if c.before == nil {
			if code := get(good); code != http.StatusOK {
				t.Fatalf("%s, another token from the same address: %d", c.name, code)
			}
		}
	}
}

// Strings that are no token, or tokens the server doesn't know: no window of theirs kept; an address past
// FailsPerMinute unknown ones is refused before the database is asked; a known token from elsewhere isn't held back.
func TestUnknownTokens(t *testing.T) {
	e := setup(t)
	known := e.token(apitokens.Spec{Name: "known", Rights: []string{"data"}, AllUnits: true})
	addr := "198.51.100.7"
	// A clock standing still in the middle of this minute (so all requests count in one window), near the real time
	// (so the known token, made for a day from now, hasn't ended by it)
	clock := time.Now().Truncate(time.Minute).Add(30 * time.Second)
	a := &API{Store: e.s, ClientAddr: func(*http.Request) string { return addr }, Now: func() time.Time { return clock }}
	h := a.Handler()
	get := func(secret string) int {
		t.Helper()
		req := httptest.NewRequest(http.MethodGet, Prefix+"token", nil)
		req.Header.Set("Authorization", "Bearer "+secret)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec.Code
	}
	for _, bad := range []string{"x", "wmapi_short", strings.Repeat("y", apitokens.Length)} {
		if code := get(bad); code != http.StatusUnauthorized {
			t.Errorf("%q: %d", bad, code)
		}
	}
	if len(a.windows) != 0 || len(a.fails) != 0 {
		t.Fatalf("strings that are no token counted: %d windows, %d addresses", len(a.windows), len(a.fails))
	}
	for i := range FailsPerMinute {
		if code := get(fmt.Sprintf("wmapi_%043d", i)); code != http.StatusUnauthorized {
			t.Fatalf("unknown token %d: %d", i+1, code)
		}
	}
	if len(a.windows) != 0 {
		t.Fatalf("unknown tokens kept %d windows", len(a.windows))
	}
	// Past the limit: refused without the database (none to ask)
	a.Store = nil
	for i := range 70 {
		if code := get(fmt.Sprintf("wmapi_%043d", 1000+i)); code != http.StatusTooManyRequests {
			t.Fatalf("unknown token %d past the limit: %d", FailsPerMinute+i+1, code)
		}
	}
	a.Store = e.s
	addr = "203.0.113.9" // another address
	if code := get(known); code != http.StatusOK {
		t.Fatalf("a known token from another address: %d", code)
	}
	if len(a.windows) != 1 {
		t.Fatalf("%d windows, want the known token's", len(a.windows))
	}
	// An IPv6 address counts by its /64
	if addressKey(netip.MustParseAddr("2001:db8:1:2:aaaa::1")) != addressKey(netip.MustParseAddr("2001:db8:1:2:bbbb::2")) ||
		addressKey(netip.MustParseAddr("::ffff:198.51.100.7")) != "198.51.100.7" {
		t.Error("the addresses' keys")
	}
}

func (e *env) send(secret, method, path string, body any, v any) int {
	e.t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			e.t.Fatal(err)
		}
		rdr = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, e.srv.URL+Prefix+path, rdr)
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer resp.Body.Close()
	if v != nil && resp.StatusCode < 300 && resp.StatusCode != http.StatusNoContent {
		if err := json.UnmarshalRead(resp.Body, v); err != nil {
			e.t.Fatalf("%s %s: %v", method, path, err)
		}
	}
	return resp.StatusCode
}

// lastEntry is the company's newest audit entry.
func (e *env) lastEntry() audit.Entry {
	e.t.Helper()
	recs, _, err := audit.Read(context.Background(), e.s, store.System, audit.CompanyChain(e.acme))
	if err != nil || len(recs) == 0 {
		e.t.Fatalf("the audit log: %v", err)
	}
	return recs[len(recs)-1].Entry
}

// The writes (22b): a token starts the actions it names on its units' computers, and changes the records of its
// units' computers (with all units: any record, the employees and the sites), each in the audit log as the token's.
func TestWrites(t *testing.T) {
	e := setup(t)
	office := e.token(apitokens.Spec{Name: "office", Rights: []string{"data", "actions"}, Groups: []string{"office"}, Actions: []string{"restart"}})
	data := e.token(apitokens.Spec{Name: "data", Rights: []string{"data"}, AllUnits: true})
	all := e.token(apitokens.Spec{Name: "all", Rights: []string{"records"}, AllUnits: true})
	finance := e.token(apitokens.Spec{Name: "finance", Rights: []string{"records"}, Computers: []string{e.pc2}})

	// Starting an action
	var started startOut
	if code := e.send(office, "POST", "actions/restart/start", startIn{Computers: []string{e.pc1}}, &started); code != http.StatusCreated || started.ID == "" {
		t.Fatalf("started: %d %+v", code, started)
	}
	var byToken bool
	if err := e.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT requested_by_token IS NOT NULL AND requested_by IS NULL FROM action_runs WHERE id = $1`,
			started.ID).Scan(&byToken)
	}); err != nil || !byToken {
		t.Fatalf("the run's requester: %v %v", byToken, err)
	}
	if en := e.lastEntry(); en.Action != "action.started" || !strings.HasPrefix(en.Actor, "token:") || en.Details["token_name"] != "office" ||
		en.Details["token_made_by"] != "admin@example.com" {
		t.Fatalf("the audit entry: %+v", en)
	}
	for name, c := range map[string]struct {
		secret, path string
		body         any
		want         int
	}{
		"outside its units":         {office, "actions/restart/start", startIn{Computers: []string{e.pc2}}, http.StatusForbidden},
		"no computers":              {office, "actions/restart/start", startIn{}, http.StatusBadRequest},
		"an action it doesn't name": {office, "actions/isolate/start", startIn{Computers: []string{e.pc1}}, http.StatusForbidden},
		"without the right":         {data, "actions/restart/start", startIn{Computers: []string{e.pc1}}, http.StatusForbidden},
		"a parameter it hasn't":     {office, "actions/restart/start", startIn{Computers: []string{e.pc1}, Params: map[string]string{"x": "1"}}, http.StatusBadRequest},
		"not the JSON":              {office, "actions/restart/start", map[string]any{"computer": e.pc1}, http.StatusBadRequest},
	} {
		if code := e.send(c.secret, "POST", c.path, c.body, nil); code != c.want {
			t.Errorf("%s: %d, want %d", name, code, c.want)
		}
	}
	// As often as it may in an hour (3), then refused
	for range 2 {
		e.send(office, "POST", "actions/restart/start", startIn{Computers: []string{e.pc1}}, nil)
	}
	if code := e.send(office, "POST", "actions/restart/start", startIn{Computers: []string{e.pc1}}, nil); code != http.StatusTooManyRequests {
		t.Errorf("a fourth start this hour: %d", code)
	}
	// A computer marked lost runs isolation only
	e.exec(`UPDATE computers SET lost = 'lock' WHERE id = $1`, e.pc1)
	if code := e.send(office, "POST", "actions/restart/start", startIn{Computers: []string{e.pc1}}, nil); code != http.StatusConflict {
		t.Errorf("a lost computer: %d", code)
	}
	e.exec(`UPDATE computers SET lost = NULL WHERE id = $1`, e.pc1)

	// The records of its units' computers
	var recs items[recordOut]
	e.get(all, "records", &recs)
	ids := map[string]string{}
	for _, r := range recs.Items {
		ids[r.Serial] = r.ID
	}
	var savedRec savedOut
	if code := e.send(finance, "PUT", "records/"+ids["SN-OFFICE-02"], recordIn{Computer: e.pc2, AssetTag: "A-2", PurchasedOn: "2026-01-31"}, &savedRec); code != http.StatusOK ||
		savedRec.ID != ids["SN-OFFICE-02"] {
		t.Fatalf("a record of its units changed: %d %+v", code, savedRec)
	}
	if en := e.lastEntry(); en.Action != "record.set" || en.Details["token_name"] != "finance" {
		t.Fatalf("the record's entry: %+v", en)
	}
	for name, c := range map[string]struct {
		method, path string
		body         any
		want         int
	}{
		"another computer's record":       {"PUT", "records/" + ids["SN-OFFICE-01"], recordIn{Serial: "X"}, http.StatusNotFound},
		"naming another computer":         {"PUT", "records/" + ids["SN-OFFICE-01"], recordIn{Computer: e.pc1}, http.StatusForbidden},
		"another company's site":          {"PUT", "records/" + ids["SN-OFFICE-02"], recordIn{Computer: e.pc2, Site: "00000000-0000-4000-8000-000000000000"}, http.StatusBadRequest},
		"moved to another computer":       {"PUT", "records/" + ids["SN-OFFICE-02"], recordIn{Computer: e.pc1}, http.StatusForbidden},
		"equipment not enrolled":          {"POST", "records", recordIn{Serial: "SN-NEW"}, http.StatusForbidden},
		"a record not enrolled's removed": {"DELETE", "records/" + ids["SN-SPARE"], nil, http.StatusNotFound},
		"a bad date":                      {"PUT", "records/" + ids["SN-OFFICE-02"], recordIn{Computer: e.pc2, PurchasedOn: "31.01.2026"}, http.StatusBadRequest},
		"a site, without all units":       {"POST", "sites", siteIn{Name: "Branch"}, http.StatusForbidden},
		"an employee, without all units":  {"POST", "employees", employeeIn{Name: "Ola"}, http.StatusForbidden},
	} {
		if code := e.send(finance, c.method, c.path, c.body, nil); code != c.want {
			t.Errorf("%s: %d, want %d", name, code, c.want)
		}
	}
	if code := e.send(finance, "DELETE", "records/"+ids["SN-OFFICE-02"], nil, nil); code != http.StatusNoContent {
		t.Fatalf("a record of its units removed: %d", code)
	}

	// With all units: equipment not enrolled, the sites and the employees
	var site, emp, rec savedOut
	if code := e.send(all, "POST", "sites", siteIn{Name: "Branch", Notes: "2nd floor"}, &site); code != http.StatusCreated || site.ID == "" {
		t.Fatalf("a site: %d %+v", code, site)
	}
	if code := e.send(all, "POST", "sites", siteIn{Name: "branch"}, nil); code != http.StatusConflict {
		t.Errorf("a site's name taken: %d", code)
	}
	if code := e.send(all, "POST", "employees", employeeIn{Name: "Ola", Site: site.ID, JoinedOn: "2026-12-01"}, &emp); code != http.StatusCreated {
		t.Fatalf("an employee: %d", code)
	}
	if code := e.send(all, "POST", "records", recordIn{Serial: "SN-NEW", Employee: emp.ID}, &rec); code != http.StatusCreated {
		t.Fatalf("equipment not enrolled: %d", code)
	}
	if code := e.send(all, "DELETE", "sites/"+site.ID, nil, nil); code != http.StatusConflict {
		t.Errorf("a site in use removed: %d", code)
	}
	if code := e.send(all, "PUT", "employees/"+emp.ID, employeeIn{Name: "Ola Nowak"}, nil); code != http.StatusOK {
		t.Errorf("an employee changed: %d", code)
	}
	if code := e.send(all, "DELETE", "employees/"+emp.ID, nil, nil); code != http.StatusNoContent {
		t.Errorf("an employee removed: %d", code)
	}
	if code := e.send(all, "DELETE", "sites/"+site.ID, nil, nil); code != http.StatusNoContent {
		t.Errorf("a site removed: %d", code)
	}
	if en := e.lastEntry(); en.Action != "site.remove" || !strings.HasPrefix(en.Actor, "token:") || en.Details["token_name"] != "all" {
		t.Fatalf("the last entry: %+v", en)
	}
	if code := e.send(all, "DELETE", "sites/"+site.ID, nil, nil); code != http.StatusNotFound {
		t.Errorf("a site removed twice: %d", code)
	}
	// Equipment not enrolled holding a BIOS password, the only copy: never removed through the API (v1.4, part
	// 33c-2; decided 2026-12-19)
	e.exec(`INSERT INTO bios_passwords (record_id, company_id, pending_id, pending_at) VALUES ($1, $2, $3, now())`,
		ids["SN-SPARE"], e.acme, strings.Repeat("ab", 16))
	if code := e.send(all, "DELETE", "records/"+ids["SN-SPARE"], nil, nil); code != http.StatusConflict {
		t.Errorf("a record holding a BIOS password removed: %d", code)
	}
}

// An action started on a computer the newest state lists but the server no longer has (removed since): 403, no run.
func TestStartRemoved(t *testing.T) {
	e := setup(t)
	office := e.token(apitokens.Spec{Name: "office", Rights: []string{"actions"}, Groups: []string{"office"}, Actions: []string{"restart"}})
	e.exec(`DELETE FROM computers WHERE id = $1`, e.pc1)
	if code := e.send(office, "POST", "actions/restart/start", startIn{Computers: []string{e.pc1}}, nil); code != http.StatusForbidden {
		t.Fatalf("a removed computer: %d, want 403", code)
	}
	var runs int
	if err := e.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT count(*) FROM action_runs WHERE computer_id = $1`, e.pc1).Scan(&runs)
	}); err != nil || runs != 0 {
		t.Fatalf("%d runs of the removed computer: %v", runs, err)
	}
	if en := e.lastEntry(); en.Action == "action.started" {
		t.Fatalf("an action started on a removed computer in the audit log: %+v", en)
	}
}

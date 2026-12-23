package records_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/store"
)

var biosNow = time.Date(2026, 12, 19, 18, 0, 0, 0, time.UTC)

// pw is a password of the id c×32, taken (when a current one) the given hours before biosNow.
func pw(c byte, hours int) *agentproto.BIOSPassword {
	return &agentproto.BIOSPassword{ID: strings.Repeat(string(c), 32), Password: strings.Repeat(string(rune('b'+c%3)), 12),
		Taken: biosNow.Add(-time.Duration(hours) * time.Hour)}
}

func takeBIOS(t *testing.T, f fixture, pc string, in agentproto.BIOSPasswordSend) agentproto.BIOSPasswordAnswer {
	t.Helper()
	a, err := records.TakeBIOSPassword(context.Background(), f.s, f.acme, pc, in, biosNow)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// biosValues is the ids of the passwords kept with a record, and its current one's when-taken.
func biosValues(t *testing.T, f fixture, record string) (ids string, taken *time.Time) {
	t.Helper()
	ctx := context.Background()
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `SELECT coalesce(string_agg(id, ',' ORDER BY id), '') FROM bios_password_values WHERE record_id = $1`,
			record).Scan(&ids); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT current_taken FROM bios_passwords WHERE record_id = $1`, record).Scan(&taken)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return ids, taken
}

func recordOfPC(t *testing.T, f fixture, pc string) string {
	t.Helper()
	var id string
	if err := f.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `SELECT id FROM records WHERE computer_id = $1`, pc).Scan(&id)
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func sqlDo(t *testing.T, f fixture, sql string, args ...any) {
	t.Helper()
	if err := f.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), sql, args...)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// A computer's own BIOS password (v1.4, part 33c-2): a new one taken before it is set, then as the current one when
// the BIOS took it, only those two kept; the current and pending one given to an agent that asks holding none, or
// gives an older one (a disk restored from a backup), its own pending one not taken then; a computer marked lost
// changing nothing but its pending one taken, given none; a newer one taking the server's place (the server
// restored); refusals; the passwords read only by the server's own work.
func TestBIOSPasswords(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	p1, p2, p3, p4 := pw('1', 72), pw('2', 0), pw('3', 48), pw('4', -1) // p4: by a clock an hour ahead
	p6, p7, p8, p9 := pw('6', 0), pw('7', 1), pw('8', 12), pw('9', 0)
	held := func(want bool) string {
		t.Helper()
		id, said, err := records.HeldBIOSPassword(ctx, f.s, f.pc1)
		if err != nil || said != want {
			t.Fatalf("held: %q %v %v", id, said, err)
		}
		return id
	}
	if held(true) != "" {
		t.Fatal("none held yet")
	}
	// pc1 has no record: one made; a new one pending
	if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Pending: p1}); a.Current != "" || a.Pending != p1.ID || a.Given != nil {
		t.Fatalf("pending: %+v", a)
	}
	record := recordOfPC(t, f, f.pc1)
	// The record holds a password: not empty, so not removed with its computer
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error { return records.DropEmpty(ctx, tx, f.acme, f.pc1) }); err != nil {
		t.Fatal(err)
	}
	if recordOfPC(t, f, f.pc1) != record {
		t.Fatal("the record removed")
	}
	// Asked, none current: the pending one given (its own: not in the audit log)
	if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Ask: true, Pending: p1}); a.Given != nil || a.GivenPending == nil ||
		*a.GivenPending != (agentproto.BIOSPassword{ID: p1.ID, Password: p1.Password}) || a.Pending != p1.ID {
		t.Fatalf("asked before any: %+v", a)
	}
	// The BIOS took it
	if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Current: p1}); a.Current != p1.ID || a.Pending != "" || held(true) != p1.ID {
		t.Fatalf("taken: %+v", a)
	}
	// Another, then a third in its place, the BIOS took the third: the first and second gone
	takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Pending: p2})
	if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Pending: p3}); a.Pending != p3.ID {
		t.Fatalf("a pending one replaced: %+v", a)
	}
	if ids, _ := biosValues(t, f, record); ids != p1.ID+","+p3.ID {
		t.Fatalf("kept: %s", ids)
	}
	if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Current: p3}); a.Current != p3.ID || a.Pending != "" {
		t.Fatalf("the third taken: %+v", a)
	}
	if ids, taken := biosValues(t, f, record); ids != p3.ID || !taken.Equal(p3.Taken) {
		t.Fatalf("kept: %s %v", ids, taken)
	}
	// One sent again as new after the BIOS took it (the agent didn't learn it): the same state
	if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Pending: p3}); a.Current != p3.ID || a.Pending != "" {
		t.Fatalf("the current one as new: %+v", a)
	}
	// A pending one whose outcome isn't known; an agent that holds none (enrolled again) asks, sending a new one: the
	// server's current and pending one given, its own not taken
	takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Pending: p8})
	if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Ask: true, Pending: p9}); a.Given == nil || a.Given.ID != p3.ID ||
		a.Given.Password != p3.Password || !a.Given.Taken.Equal(p3.Taken) || a.GivenPending == nil || a.GivenPending.ID != p8.ID ||
		!a.GivenPending.Taken.IsZero() || a.Pending != p8.ID {
		t.Fatalf("given: %+v", a)
	}
	// Its disk restored from a backup: the agent gives the first, older than the BIOS's: the server's given, the
	// first not kept
	if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Current: p1}); a.Current != p3.ID || a.Given == nil || a.Given.ID != p3.ID ||
		a.GivenPending == nil || a.GivenPending.ID != p8.ID {
		t.Fatalf("an older one: %+v", a)
	}
	if ids, _ := biosValues(t, f, record); ids != p3.ID+","+p8.ID {
		t.Fatalf("kept: %s", ids)
	}
	// Marked lost: none given, nor said in the poll, no new one taken, nor a newer one; only that its BIOS took the
	// pending one
	sqlDo(t, f, `UPDATE computers SET lost = 'lock' WHERE id = $1`, f.pc1)
	held(false)
	for name, in := range map[string]agentproto.BIOSPasswordSend{"asked": {Ask: true}, "older": {Current: p1},
		"new": {Pending: p6}, "newer": {Current: p7}} {
		if a := takeBIOS(t, f, f.pc1, in); a.Given != nil || a.GivenPending != nil || a.Current != p3.ID || a.Pending != p8.ID {
			t.Fatalf("lost, %s: %+v", name, a)
		}
	}
	if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Current: p8}); a.Current != p8.ID || a.Pending != "" {
		t.Fatalf("lost, the pending one taken: %+v", a)
	}
	sqlDo(t, f, `UPDATE computers SET lost = NULL WHERE id = $1`, f.pc1)
	// The server restored from a backup: the agent's, newer, takes its place (when taken: by a clock ahead, the
	// server's now)
	if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Current: p4}); a.Current != p4.ID || a.Given != nil {
		t.Fatalf("a newer one: %+v", a)
	}
	if ids, taken := biosValues(t, f, record); ids != p4.ID || !taken.Equal(biosNow) {
		t.Fatalf("kept: %s %v", ids, taken)
	}
	// Refused: not as an agent makes it, a current one without when taken, one sent as both, one of a held id with
	// another password
	other := *p4
	other.Password = "dddddddddddd" // p4's is c×12
	for name, in := range map[string]agentproto.BIOSPasswordSend{
		"bad":            {Pending: &agentproto.BIOSPassword{ID: p1.ID, Password: "short"}},
		"bad current":    {Current: &agentproto.BIOSPassword{ID: "x", Password: p1.Password, Taken: biosNow}},
		"not when":       {Current: &agentproto.BIOSPassword{ID: p1.ID, Password: p1.Password}},
		"both of one id": {Current: p2, Pending: p2},
		"another value":  {Current: &other},
		"another as new": {Pending: &other},
	} {
		if _, err := records.TakeBIOSPassword(ctx, f.s, f.acme, f.pc1, in, biosNow); !errors.Is(err, records.ErrBIOSPassword) {
			t.Errorf("%s: %v", name, err)
		}
	}
	all := ""
	for _, p := range []*agentproto.BIOSPassword{p1, p2, p3, p4, p6, p7, p8, p9} {
		all += p.Password + "|"
	}
	for action, n := range map[string]int{"bios_password.sent": 4, "bios_password.set": 4, "bios_password.given": 2} {
		got := entries(t, f, action)
		if len(got) != n {
			t.Errorf("%s: %v", action, got)
		}
		for _, e := range got {
			for _, secret := range strings.Split(strings.TrimSuffix(all, "|"), "|") {
				if strings.Contains(e, `"`+secret+`"`) {
					t.Errorf("%s: a password: %s", action, e)
				}
			}
		}
	}
	if got := entries(t, f, "bios_password.set"); len(got) == 4 && !strings.Contains(got[3], `"replaced":"`+p8.ID+`"`) {
		t.Errorf("the restored server's replaced: %v", got)
	}
	if got := entries(t, f, "bios_password.given"); len(got) != 2 || !strings.Contains(got[0], `"why":"asked"`) ||
		!strings.Contains(got[0], `"pending":"`+p8.ID+`"`) || !strings.Contains(got[1], `"why":"older"`) {
		t.Errorf("why given: %v", got)
	}
	// The members read the ids, not the passwords; another company's nothing
	for who, want := range map[string]int{f.admin: 1, f.person: 1, f.other_: 0} {
		var states, secrets int
		if err := f.s.Tx(ctx, store.Who{Account: who}, func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM bios_passwords`).Scan(&states); err != nil {
				return err
			}
			return tx.QueryRow(ctx, `SELECT count(*) FROM bios_password_values`).Scan(&secrets)
		}); err != nil || states != want || secrets != 0 {
			t.Errorf("%s reads %d states, %d passwords: %v", who, states, secrets, err)
		}
	}
	// Its record removed: an empty one in its place, with the password
	if err := records.Remove(ctx, f.s, f.admin, f.acme, record, false); err != nil {
		t.Fatal(err)
	}
	record = recordOfPC(t, f, f.pc1)
	if ids, _ := biosValues(t, f, record); held(true) != p4.ID || ids != p4.ID {
		t.Fatalf("moved with the record in its place: %s", ids)
	}
	// The computer removed: its record (not empty) stays; removed as equipment not enrolled only when the
	// administrator says the password goes with it (decided 2026-12-19), never through the API
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := records.DropEmpty(ctx, tx, f.acme, f.pc1); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `DELETE FROM computers WHERE id = $1`, f.pc1)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if b, err := records.BIOSPasswordOf(ctx, f.s, f.admin, f.acme, record, ""); err != nil || !b.Held() {
		t.Fatalf("holds: %+v %v", b, err)
	}
	if err := records.Remove(ctx, f.s, f.admin, f.acme, record, false); !errors.Is(err, records.ErrBIOSPasswordHeld) {
		t.Fatalf("removed unsaid: %v", err)
	}
	api := records.Actor{Token: &records.TokenActor{ID: "t", Name: "API", MadeBy: f.admin, All: true}}
	if err := records.RemoveBy(ctx, f.s, api, f.acme, record); !errors.Is(err, records.ErrBIOSPasswordHeld) {
		t.Fatalf("removed through the API: %v", err)
	}
	if err := records.Remove(ctx, f.s, f.admin, f.acme, record, true); err != nil {
		t.Fatal(err)
	}
	if ids, _ := biosValues(t, f, record); ids != "" {
		t.Fatalf("passwords left: %s", ids)
	}
	if got := entries(t, f, "record.remove"); len(got) != 2 || !strings.Contains(got[1], `"bios_password":"removed"`) {
		t.Fatalf("the removals: %v", got)
	}
}

// biosSide is what a record holds: a current one (taken when its pw says) and a pending one.
type biosSide struct{ cur, pend *agentproto.BIOSPassword }

// A computer enrolled again, whose agent sent passwords before an administrator gave it its record (part 33c-2):
// still offered the record, its own given up, its passwords moving to the record taken, the newer staying: its
// current one when its BIOS took it after the record's (with its pending one), else the record's, with the record's
// pending one (whose outcome isn't known), its own when the record has none.
func TestBIOSPasswordsTake(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		old, own   biosSide
		ids, moved string
		taken      int // hours before biosNow
	}{
		"its pending one":              {biosSide{pw('1', 72), nil}, biosSide{nil, pw('3', 0)}, "1,3", `{"pending":"3"}`, 72},
		"the record's pending one":     {biosSide{pw('1', 72), pw('2', 0)}, biosSide{nil, pw('3', 0)}, "1,2", "", 72},
		"its newer current one":        {biosSide{pw('1', 72), pw('2', 0)}, biosSide{pw('4', 1), nil}, "4", `{"current":"4"}`, 1},
		"its newer one, and a pending": {biosSide{pw('1', 72), nil}, biosSide{pw('4', 1), pw('5', 0)}, "4,5", `{"current":"4","pending":"5"}`, 1},
		"its older current one":        {biosSide{pw('1', 72), nil}, biosSide{pw('4', 96), nil}, "1", "", 72},
		"a record holding none":        {biosSide{nil, nil}, biosSide{pw('4', 1), nil}, "4", `{"current":"4"}`, 1},
	} {
		t.Run(name, func(t *testing.T) {
			f := setup(t)
			set := func(pc string, sd biosSide) {
				if sd.cur != nil {
					takeBIOS(t, f, pc, agentproto.BIOSPasswordSend{Pending: sd.cur})
					takeBIOS(t, f, pc, agentproto.BIOSPasswordSend{Current: sd.cur})
				}
				if sd.pend != nil {
					takeBIOS(t, f, pc, agentproto.BIOSPasswordSend{Pending: sd.pend})
				}
			}
			// pc2 was the laptop; removed, enrolled again as pc1 (its inventory's serial PF3ABC12)
			set(f.pc2, c.old)
			say := func(pc, problem string) {
				t.Helper()
				if _, err := records.TakeBIOSPassword(ctx, f.s, f.acme, pc, agentproto.BIOSPasswordSend{Problem: &problem}, biosNow); err != nil {
					t.Fatal(err)
				}
			}
			if name != "a record holding none" {
				say(f.pc2, "refused") // the laptop's before, stale
			} else { // its record, as its enrollment made it: no BIOS password's row
				sqlDo(t, f, `INSERT INTO records (company_id, computer_id, set_at) VALUES ($1, $2, now())`, f.acme, f.pc2)
			}
			record := recordOfPC(t, f, f.pc2)
			sqlDo(t, f, `UPDATE records SET serial = 'PF3ABC12', notes = 'the laptop' WHERE id = $1`, record)
			sqlDo(t, f, `DELETE FROM computers WHERE id = $1`, f.pc2)
			set(f.pc1, c.own)
			if name == "its older current one" || name == "a record holding none" {
				say(f.pc1, "lenovo-first") // the computer's, said last: goes with it
			}
			own := recordOfPC(t, f, f.pc1)
			// Both shown (part 33c-3): each mark goes with its password
			for _, by := range [][2]string{{record, ""}, {"", f.pc1}} {
				if by[0] != "" && c.old.cur == nil && c.old.pend == nil {
					continue
				}
				if _, _, err := records.ShowBIOSPassword(ctx, f.s, f.admin, f.acme, by[0], by[1], biosNow); err != nil {
					t.Fatal(err)
				}
			}
			if offers, err := records.Offers(ctx, f.s, f.admin, f.acme); err != nil || offers[f.pc1].ID != record {
				t.Fatalf("offers: %v %v", offers, err)
			}
			if err := records.Take(ctx, f.s, f.admin, f.acme, record, f.pc1, biosNow); err != nil {
				t.Fatal(err)
			}
			want := []string{}
			for _, id := range strings.Split(c.ids, ",") {
				want = append(want, strings.Repeat(id, 32))
			}
			if ids, taken := biosValues(t, f, record); ids != strings.Join(want, ",") || !taken.Equal(biosNow.Add(-time.Duration(c.taken)*time.Hour)) {
				t.Fatalf("after the take: %s %v", ids, taken)
			}
			if ids, _ := biosValues(t, f, own); ids != "" {
				t.Fatalf("its own record's left: %s", ids)
			}
			wantProblem := ""
			if name == "its older current one" || name == "a record holding none" {
				wantProblem = "lenovo-first"
			}
			if b, err := records.BIOSPasswordOf(ctx, f.s, f.admin, f.acme, record, ""); err != nil || b.Problem != wantProblem {
				t.Fatalf("the problem after the take: %+v %v", b, err)
			}
			if b, err := records.BIOSPasswordOf(ctx, f.s, f.admin, f.acme, record, ""); err != nil || !b.CurrentShown.Equal(biosNow) ||
				b.PendingID != "" && !b.PendingShown.Equal(biosNow) {
				t.Fatalf("the marks after the take: %+v %v", b, err)
			}
			moved := strings.NewReplacer(`"1"`, `"`+pw('1', 0).ID+`"`, `"3"`, `"`+pw('3', 0).ID+`"`, `"4"`, `"`+pw('4', 0).ID+`"`,
				`"5"`, `"`+pw('5', 0).ID+`"`).Replace(c.moved)
			got := entries(t, f, "record.set")
			if len(got) != 1 || c.moved == "" && strings.Contains(got[0], "bios_password") ||
				c.moved != "" && !strings.Contains(got[0], `"bios_password":`+moved) {
				t.Fatalf("the take: %v", got)
			}
			// Asked, the record's given, each said to be the laptop's (another computer's: changed) or its own (part 33c-4)
			other := func(id string) bool { return id[0] == '1' || id[0] == '2' }
			if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Ask: true}); a.Given == nil || a.Given.ID != want[0] ||
				a.GivenOther != other(want[0]) || len(want) == 2 && (a.GivenPending == nil || a.GivenPending.ID != want[1] ||
				a.GivenPendingOther != other(want[1])) {
				t.Fatalf("given after the take: %+v", a)
			}
			// The laptop's pending one the BIOS took: still the laptop's, given so
			if name == "the record's pending one" {
				taken := *pw('2', 0)
				takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Current: &taken})
				if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Ask: true}); a.Given == nil || a.Given.ID != taken.ID || !a.GivenOther {
					t.Fatalf("the laptop's pending one taken: %+v", a)
				}
			}
		})
	}
	// A computer without its own record (gone): why the item couldn't set one on the laptop isn't its
	{
		f := setup(t)
		takeBIOS(t, f, f.pc2, agentproto.BIOSPasswordSend{Pending: pw('1', 0)})
		problem := "refused"
		takeBIOS(t, f, f.pc2, agentproto.BIOSPasswordSend{Problem: &problem})
		record := recordOfPC(t, f, f.pc2)
		sqlDo(t, f, `UPDATE records SET serial = 'PF3ABC12' WHERE id = $1`, record)
		sqlDo(t, f, `DELETE FROM computers WHERE id = $1`, f.pc2)
		sqlDo(t, f, `DELETE FROM records WHERE computer_id = $1`, f.pc1)
		if err := records.Take(ctx, f.s, f.admin, f.acme, record, f.pc1, biosNow); err != nil {
			t.Fatal(err)
		}
		if b, err := records.BIOSPasswordOf(ctx, f.s, f.admin, f.acme, record, ""); err != nil || b.Problem != "" || b.PendingID != pw('1', 0).ID {
			t.Fatalf("taken by a computer without its own record: %+v %v", b, err)
		}
	}
	// A computer's own record an administrator gave something isn't given up
	f := setup(t)
	takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Pending: pw('5', 0)})
	sqlDo(t, f, `UPDATE records SET notes = 'kept' WHERE computer_id = $1`, f.pc1)
	var spare string
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO records (company_id, serial, set_at) VALUES ($1, 'PF3ABC12', now()) RETURNING id`, f.acme).Scan(&spare)
	}); err != nil {
		t.Fatal(err)
	}
	if offers, err := records.Offers(ctx, f.s, f.admin, f.acme); err != nil || offers[f.pc1].ID != "" {
		t.Fatalf("offered over a record with notes: %v %v", offers, err)
	}
	if err := records.Take(ctx, f.s, f.admin, f.acme, spare, f.pc1, biosNow); !errors.Is(err, records.ErrComputerTaken) {
		t.Fatalf("taken over a record with notes: %v", err)
	}
}

// Showing a record's BIOS passwords (v1.4, part 33c-3): to the company's administrators only, by the computer or the
// record, audited without a password, each marked shown, the mark going with its password (the pending one taken
// keeps it, a new one has none, one gone takes it); read by the company's members only; the closing's export once the
// removal is announced, each counted as shown.
func TestBIOSPasswordShown(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	p1, p2, p3 := pw('1', 2), pw('2', 1), pw('3', 0)
	if b, err := records.BIOSPasswordOf(ctx, f.s, f.admin, f.acme, "", f.pc1); err != nil || b.Held() {
		t.Fatalf("none: %+v %v", b, err)
	}
	if _, _, err := records.ShowBIOSPassword(ctx, f.s, f.admin, f.acme, "", f.pc1, biosNow); !errors.Is(err, records.ErrNoBIOSPassword) {
		t.Fatalf("none shown: %v", err)
	}
	for _, in := range []agentproto.BIOSPasswordSend{{Pending: p1}, {Current: p1}, {Pending: p2}} {
		takeBIOS(t, f, f.pc1, in)
	}
	record := recordOfPC(t, f, f.pc1)
	b, err := records.BIOSPasswordOf(ctx, f.s, f.person, f.acme, record, "")
	if err != nil || b.RecordID != record || b.CurrentID != p1.ID || b.PendingID != p2.ID || !b.CurrentTaken.Equal(p1.Taken) ||
		!b.CurrentAt.Equal(biosNow) || !b.PendingAt.Equal(biosNow) || !b.CurrentShown.IsZero() || !b.PendingShown.IsZero() {
		t.Fatalf("held: %+v %v", b, err)
	}
	// Not the company's administrators: refused, nothing marked
	for who, want := range map[string]error{f.person: chains.ErrNotAdmin, f.other_: chains.ErrNotMember} {
		if _, _, err := records.ShowBIOSPassword(ctx, f.s, who, f.acme, "", f.pc1, biosNow); !errors.Is(err, want) {
			t.Fatalf("shown to %s: %v", who, err)
		}
	}
	if b, _ := records.BIOSPasswordOf(ctx, f.s, f.admin, f.acme, "", f.pc1); !b.CurrentShown.IsZero() {
		t.Fatal("marked when refused")
	}
	// The other company's members see nothing of it
	if b, err := records.BIOSPasswordOf(ctx, f.s, f.other_, f.acme, record, ""); err != nil || b.Held() {
		t.Fatalf("seen by another company: %+v %v", b, err)
	}
	b, values, err := records.ShowBIOSPassword(ctx, f.s, f.admin, f.acme, "", f.pc1, biosNow)
	if err != nil || values[p1.ID] != p1.Password || values[p2.ID] != p2.Password || len(values) != 2 ||
		!b.CurrentShown.Equal(biosNow) || !b.PendingShown.Equal(biosNow) {
		t.Fatalf("shown: %+v %v %v", b, values, err)
	}
	shown := entries(t, f, "bios_password.shown")
	if len(shown) != 1 || !strings.Contains(shown[0], p1.ID) || !strings.Contains(shown[0], p2.ID) || !strings.Contains(shown[0], record) ||
		strings.Contains(shown[0], p1.Password) || strings.Contains(shown[0], p2.Password) {
		t.Fatalf("audit: %v", shown)
	}
	// The BIOS took the pending one: shown still; a new one: not shown; the one gone: its mark gone
	takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Current: p2})
	takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Pending: p3})
	if b, err := records.BIOSPasswordOf(ctx, f.s, f.admin, f.acme, record, ""); err != nil || b.CurrentID != p2.ID ||
		!b.CurrentShown.Equal(biosNow) || b.PendingID != p3.ID || !b.PendingShown.IsZero() {
		t.Fatalf("after: %+v %v", b, err)
	}
	var marks int
	if err := f.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM bios_password_shown WHERE record_id = $1`, record).Scan(&marks)
	}); err != nil || marks != 1 {
		t.Fatalf("marks: %d %v", marks, err)
	}
	// The export: once the removal is announced, the administrators only
	if _, err := records.ExportBIOSPasswords(ctx, f.s, f.admin, f.acme, biosNow); !errors.Is(err, accounts.ErrNotAnnounced) {
		t.Fatalf("not announced: %v", err)
	}
	sqlDo(t, f, `UPDATE companies SET removal_announced_at = now(), removal_close_on = current_date + 30 WHERE id = $1`, f.acme)
	if _, err := records.ExportBIOSPasswords(ctx, f.s, f.person, f.acme, biosNow); !errors.Is(err, chains.ErrNotAdmin) {
		t.Fatalf("exported to a person: %v", err)
	}
	if n, err := records.BIOSPasswordsHeld(ctx, f.s, f.person, f.acme); err != nil || n != 1 {
		t.Fatalf("held: %d %v", n, err)
	}
	later := biosNow.Add(time.Hour)
	out, err := records.ExportBIOSPasswords(ctx, f.s, f.admin, f.acme, later)
	if err != nil || len(out) != 2 {
		t.Fatalf("exported: %+v %v", out, err)
	}
	for i, want := range []struct {
		which string
		p     *agentproto.BIOSPassword
		since time.Time
	}{{"current", p2, p2.Taken}, {"pending", p3, biosNow}} {
		if e := out[i]; e.RecordID != record || e.ComputerID != f.pc1 || e.ComputerName != "OFFICE-01" || e.Which != want.which ||
			e.ID != want.p.ID || e.Password != want.p.Password || !e.Since.Equal(want.since) {
			t.Fatalf("exported %d: %+v", i, e)
		}
	}
	if b, _ := records.BIOSPasswordOf(ctx, f.s, f.admin, f.acme, record, ""); !b.CurrentShown.Equal(later) || !b.PendingShown.Equal(later) {
		t.Fatalf("exported, not marked: %+v", b)
	}
	if shown := entries(t, f, "bios_password.shown"); len(shown) != 2 || !strings.Contains(shown[1], `"export":true`) ||
		strings.Contains(shown[1], p3.Password) {
		t.Fatalf("export's audit: %v", shown)
	}
	// Its record removed: the computer's empty one in its place takes them, with their marks
	if err := records.Remove(ctx, f.s, f.admin, f.acme, record, false); err != nil {
		t.Fatal(err)
	}
	if b, err := records.BIOSPasswordOf(ctx, f.s, f.admin, f.acme, "", f.pc1); err != nil || b.RecordID == record || b.CurrentID != p2.ID ||
		!b.CurrentShown.Equal(later) || !b.PendingShown.Equal(later) {
		t.Fatalf("moved with the record: %+v %v", b, err)
	}
}

// Why the item can't set one (part 33c-4): kept since it was first said, another one in its place, cleared by the
// agent or by a password the BIOS took; not one of the item's refused; a computer marked lost changes none.
func TestBIOSPasswordProblem(t *testing.T) {
	ctx := context.Background()
	f := setup(t)
	say := func(at time.Time, problem string) error {
		_, err := records.TakeBIOSPassword(ctx, f.s, f.acme, f.pc1, agentproto.BIOSPasswordSend{Problem: &problem}, at)
		return err
	}
	state := func() records.BIOSPasswordState {
		t.Helper()
		b, err := records.BIOSPasswordOf(ctx, f.s, f.person, f.acme, "", f.pc1)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if err := say(biosNow, "lenovo-first"); err != nil {
		t.Fatal(err)
	}
	if b := state(); b.Problem != "lenovo-first" || !b.ProblemAt.Equal(biosNow) || b.Held() {
		t.Fatalf("said: %+v", b)
	}
	if err := say(biosNow.Add(time.Hour), "lenovo-first"); err != nil {
		t.Fatal(err)
	}
	if b := state(); !b.ProblemAt.Equal(biosNow) {
		t.Fatalf("said again: %+v", b)
	}
	if err := say(biosNow.Add(2*time.Hour), "refused"); err != nil {
		t.Fatal(err)
	}
	if b := state(); b.Problem != "refused" || !b.ProblemAt.Equal(biosNow.Add(2*time.Hour)) {
		t.Fatalf("another: %+v", b)
	}
	if err := say(biosNow, "other"); !errors.Is(err, records.ErrBIOSPassword) {
		t.Fatalf("not the item's: %v", err)
	}
	if err := say(biosNow, ""); err != nil {
		t.Fatal(err)
	}
	if b := state(); b.Problem != "" || !b.ProblemAt.IsZero() {
		t.Fatalf("cleared: %+v", b)
	}
	// A password the BIOS took clears it: the BIOS without one after a BIOS update (part 33d-3c), its own set after
	if err := say(biosNow, "removed"); err != nil {
		t.Fatal(err)
	}
	takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Pending: pw('1', 0)})
	if b := state(); b.Problem != "removed" || b.PendingID == "" {
		t.Fatalf("a pending one sent: %+v", b)
	}
	takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Current: pw('1', 0)})
	if b := state(); b.Problem != "" || b.CurrentID != pw('1', 0).ID {
		t.Fatalf("taken: %+v", b)
	}
	// Marked lost: none said, the one before kept
	if err := say(biosNow, "refused"); err != nil {
		t.Fatal(err)
	}
	sqlDo(t, f, `UPDATE computers SET lost = 'lock' WHERE id = $1`, f.pc1)
	if err := say(biosNow.Add(time.Hour), "maker"); err != nil {
		t.Fatal(err)
	}
	if b := state(); b.Problem != "refused" {
		t.Fatalf("lost: %+v", b)
	}
	// The computer gone: its record keeps its password, the item's problem not shown
	record := recordOfPC(t, f, f.pc1)
	sqlDo(t, f, `DELETE FROM computers WHERE id = $1`, f.pc1)
	if b, err := records.BIOSPasswordOf(ctx, f.s, f.person, f.acme, record, ""); err != nil || b.CurrentID == "" || b.Problem != "" ||
		!b.ProblemAt.IsZero() {
		t.Fatalf("gone: %+v %v", b, err)
	}
}

// Another computer's (part 33c-4): its own pending one given back to an agent asking holding no current one isn't
// in the audit log (it asks at each of the item's runs), another computer's is; a newer one its BIOS took drops
// another computer's pending one, not its own (maybe the BIOS's).
func TestBIOSPasswordOthers(t *testing.T) {
	f := setup(t)
	takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Pending: pw('1', 0)})
	if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Ask: true}); a.GivenPending == nil || a.GivenPendingOther ||
		len(entries(t, f, "bios_password.given")) != 0 {
		t.Fatalf("its own given back: %+v %v", a, entries(t, f, "bios_password.given"))
	}
	record := recordOfPC(t, f, f.pc1)
	sqlDo(t, f, `UPDATE bios_passwords SET pending_by = 'another' WHERE record_id = $1`, record)
	a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Ask: true})
	if a.GivenPending == nil || !a.GivenPendingOther || len(entries(t, f, "bios_password.given")) != 1 {
		t.Fatalf("another's given: %+v %v", a, entries(t, f, "bios_password.given"))
	}
	// Asked again holding it (the item's next run): given back, not again in the audit log; another value: given
	if b := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Ask: true, Pending: a.GivenPending}); b.GivenPending == nil ||
		len(entries(t, f, "bios_password.given")) != 1 {
		t.Fatalf("asked again holding it: %+v %v", b, entries(t, f, "bios_password.given"))
	}
	if b := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Ask: true, Pending: pw('2', 0)}); b.GivenPending == nil ||
		b.GivenPending.ID != pw('1', 0).ID || len(entries(t, f, "bios_password.given")) != 2 {
		t.Fatalf("asked holding another one: %+v %v", b, entries(t, f, "bios_password.given"))
	}
	if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Current: pw('3', 1)}); a.Current != pw('3', 0).ID || a.Pending != "" {
		t.Fatalf("another's pending one beside a newer one: %+v", a)
	}
	if ids, _ := biosValues(t, f, record); ids != pw('3', 0).ID {
		t.Fatalf("kept: %s", ids)
	}
	if got := entries(t, f, "bios_password.set"); len(got) != 1 || !strings.Contains(got[0], `"dropped":"`+pw('1', 0).ID+`"`) {
		t.Fatalf("the audit: %v", got)
	}
	takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Pending: pw('4', 0)})
	if a := takeBIOS(t, f, f.pc1, agentproto.BIOSPasswordSend{Current: pw('5', 0)}); a.Current != pw('5', 0).ID || a.Pending != pw('4', 0).ID {
		t.Fatalf("its own pending one beside a newer one: %+v", a)
	}
}

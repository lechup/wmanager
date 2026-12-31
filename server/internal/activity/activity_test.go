package activity_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/activity"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// A computer's days: a person's kept, then the one made later in its place, one made before it not; the computer's
// own; an employee not on its company's list, or another company's, nothing kept; a day older than kept not taken,
// one not as the computers give it refused; after 90 days pruned.
func TestTake(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	now := time.Date(2027, 3, 2, 3, 0, 0, 0, time.UTC)
	pc := strings.Repeat("a", 64)
	var acme, other, emp, stranger string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		for _, x := range []struct {
			sql string
			to  *string
		}{{`INSERT INTO companies (name) VALUES ('Acme') RETURNING id`, &acme}, {`INSERT INTO companies (name) VALUES ('Other') RETURNING id`, &other}} {
			if err := tx.QueryRow(ctx, x.sql).Scan(x.to); err != nil {
				return err
			}
		}
		if err := tx.QueryRow(ctx, `INSERT INTO employees (company_id, name, created_at) VALUES ($1, 'Anna', $2) RETURNING replace(id::text, '-', '')`,
			acme, now).Scan(&emp); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO employees (company_id, name, created_at) VALUES ($1, 'Olga', $2) RETURNING replace(id::text, '-', '')`,
			other, now).Scan(&stranger)
	}); err != nil {
		t.Fatal(err)
	}
	day := func(active int64) agentproto.ActivityDay {
		return agentproto.ActivityDay{Date: "2027-03-01", Employee: emp, ActiveMs: active, HoursMs: [24]int64{9: active},
			Programs: []agentproto.ActivityProgram{{Program: `C:\a.exe`, Name: "A", Ms: active}},
			Network:  []agentproto.ActivityNetwork{{Program: `c:\a.exe`, SentBytes: 1, RecvBytes: 2}}}
	}
	take := func(rev int64, d agentproto.ActivityDay) bool {
		t.Helper()
		kept, err := activity.Take(ctx, s, acme, pc, agentproto.ActivitySend{Rev: rev, Day: d}, now)
		if err != nil {
			t.Fatal(err)
		}
		return kept
	}
	active := func() (n int64, sums string) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT active_ms, sums::text FROM activity_days WHERE computer_id = $1 AND day = '2027-03-01'`, pc).Scan(&n, &sums)
		}); err != nil {
			t.Fatal(err)
		}
		return n, sums
	}
	if !take(10, day(1000)) {
		t.Fatal("not kept")
	}
	if !take(20, day(2000)) || take(15, day(1500)) || take(20, day(2500)) {
		t.Fatal("the later one")
	}
	if n, sums := active(); n != 2000 || !strings.Contains(sums, `"started": []`) || !strings.Contains(sums, `C:\\a.exe`) {
		t.Fatal(n, sums)
	}
	// Each list kept the most first
	mixed := day(3000)
	mixed.Programs = []agentproto.ActivityProgram{{Program: `C:\small.exe`, Ms: 1}, {Program: `C:\big.exe`, Ms: 2999}}
	mixed.Network = []agentproto.ActivityNetwork{{Program: `c:\x.exe`, SentBytes: 1}, {Program: `c:\y.exe`, RecvBytes: 9}}
	mixed.Started = []agentproto.ActivityStarted{{Program: `C:\once.exe`, Count: 1}, {Program: `C:\often.exe`, Count: 5}}
	mixed.Prints = []agentproto.ActivityPrints{{Printer: "A", Jobs: 1, Pages: 1}, {Printer: "B", Jobs: 1, Pages: 4}}
	mixed.Titles = []agentproto.ActivityTitle{{Browser: "msedge", Title: "x", Ms: 1}, {Browser: "msedge", Title: "y", Ms: 2}}
	if !take(30, mixed) {
		t.Fatal("not kept")
	}
	_, sums := active()
	for _, pair := range [][2]string{{"big.exe", "small.exe"}, {"y.exe", "x.exe"}, {"often.exe", "once.exe"}, {`"B"`, `"A"`}, {`"y"`, `"x"`}} {
		if i, j := strings.Index(sums, pair[0]), strings.Index(sums, pair[1]); i < 0 || j < 0 || i > j {
			t.Fatalf("%s before %s: %s", pair[0], pair[1], sums)
		}
	}
	own := agentproto.ActivityDay{Date: "2027-03-01", Power: &agentproto.ActivityPower{Sleeps: 2}}
	if !take(10, own) || take(10, own) {
		t.Fatal("the computer's own")
	}
	for _, e := range []string{stranger, strings.Repeat("0", 32)} {
		d := day(1)
		d.Employee = e
		if take(30, d) {
			t.Fatal("an employee not on the list kept:", e)
		}
	}
	old := day(1)
	old.Date = "2026-11-30"
	if take(30, old) {
		t.Fatal("a day too old kept")
	}
	bad := day(1)
	bad.Power = &agentproto.ActivityPower{} // a person's day holds none
	if _, err := activity.Take(ctx, s, acme, pc, agentproto.ActivitySend{Rev: 1, Day: bad}, now); !errors.Is(err, activity.ErrDay) {
		t.Fatal("a bad day taken:", err)
	}
	if _, err := activity.Take(ctx, s, acme, pc, agentproto.ActivitySend{Rev: 0, Day: day(1)}, now); !errors.Is(err, activity.ErrDay) {
		t.Fatal("no rev taken:", err)
	}
	if _, err := activity.Take(ctx, s, acme, pc, agentproto.ActivitySend{Rev: now.Add(activity.MaxAhead + time.Minute).UnixMilli(), Day: day(1)},
		now); !errors.Is(err, activity.ErrDay) {
		t.Fatal("a rev far ahead taken:", err)
	}
	// An odd program fitted, not the day refused
	odd := day(3000)
	odd.Programs = append(odd.Programs, agentproto.ActivityProgram{Program: "C:\\b\x7f.exe", Ms: 1})
	if !take(40, odd) {
		t.Fatal("an odd program's day")
	}
	if _, sums := active(); !strings.Contains(sums, `C:\\b.exe`) {
		t.Fatal(sums)
	}
	// A time past the day's brought within it, the day kept
	if !take(41, day(26*3600*1000)) {
		t.Fatal("a day's time past its bounds")
	}
	if n, _ := active(); n != 25*3600*1000 {
		t.Fatal("not within its bounds:", n)
	}
	// Enrolled again in another company, the same key: its own rows, the first company's left
	if kept, err := activity.Take(ctx, s, other, pc, agentproto.ActivitySend{Rev: 50, Day: own}, now); err != nil || !kept {
		t.Fatal("the other company's own day:", kept, err)
	}
	var companies int
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(DISTINCT company_id) FROM activity_power WHERE computer_id = $1`, pc).Scan(&companies)
	}); err != nil || companies != 2 {
		t.Fatal("the first company's day moved:", companies, err)
	}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM activity_power WHERE company_id = $1`, other)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Past MaxPeople on a date: not kept; past MaxHour in the hour: to give again later
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `WITH e AS (INSERT INTO employees (company_id, name, created_at) SELECT $1, 'E' || n, $2 FROM generate_series(1, $3::int) n RETURNING id)
		                        INSERT INTO activity_days (company_id, computer_id, employee_id, day, rev, received_at, active_ms, not_gathered_ms, hours_ms, sums)
		                        SELECT $1, $4, id, '2027-02-28', 1, $5, 0, 0, array_fill(0::bigint, ARRAY[24]), '{}' FROM e`,
			acme, now, activity.MaxPeople, pc, now.Add(-2*time.Hour))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	crowded := day(1)
	crowded.Date = "2027-02-28"
	if take(60, crowded) || !take(61, day(4000)) {
		t.Fatal("past MaxPeople")
	}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE activity_days SET received_at = $1 WHERE company_id = $2 AND day = '2027-02-28'`, now, acme); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO activity_days (company_id, computer_id, employee_id, day, rev, received_at, active_ms, not_gathered_ms, hours_ms, sums)
		                        SELECT company_id, computer_id, employee_id, '2027-02-27', 1, $1, 0, 0, hours_ms, '{}' FROM activity_days
		                        WHERE company_id = $2 AND day = '2027-02-28' LIMIT $3`, now, acme, activity.MaxHour-activity.MaxPeople)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := activity.Take(ctx, s, acme, pc, agentproto.ActivitySend{Rev: 70, Day: day(5000)}, now); !errors.Is(err, activity.ErrBusy) {
		t.Fatal("past MaxHour:", err)
	}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM activity_days WHERE day IN ('2027-02-27', '2027-02-28')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// Pruned: 90 days after their day, not before
	count := func() (n int) {
		t.Helper()
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT (SELECT count(*) FROM activity_days) + (SELECT count(*) FROM activity_power)`).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	prune := func(at time.Time) int64 {
		t.Helper()
		var n int64
		if err := s.Tx(ctx, store.System, func(tx pgx.Tx) (err error) { n, err = activity.Prune(ctx, tx, acme, at); return err }); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if prune(time.Date(2027, 5, 30, 23, 0, 0, 0, time.UTC)) != 0 || count() != 2 {
		t.Fatal("pruned before its 90 days")
	}
	// An hour after the date turned (PruneMargin: a day taken a moment before the turn goes with it)
	if prune(time.Date(2027, 5, 31, 0, 59, 0, 0, time.UTC)) != 0 || count() != 2 {
		t.Fatal("pruned within the margin")
	}
	if n := prune(time.Date(2027, 5, 31, 1, 0, 0, 0, time.UTC)); n != 2 || count() != 0 {
		t.Fatal("not pruned after its 90 days:", n)
	}
}

// The computers with days: each with its people (each one once) and its latest date, of the computers given only.
func TestMachines(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	now := time.Date(2027, 3, 2, 3, 0, 0, 0, time.UTC)
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	var acme, anna, ola string
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO employees (company_id, name, created_at) VALUES ($1, 'Anna', $2) RETURNING replace(id::text, '-', '')`, acme, now).Scan(&anna); err != nil {
			return err
		}
		return tx.QueryRow(ctx, `INSERT INTO employees (company_id, name, created_at) VALUES ($1, 'Ola', $2) RETURNING replace(id::text, '-', '')`, acme, now).Scan(&ola)
	}); err != nil {
		t.Fatal(err)
	}
	for _, d := range []struct{ pc, emp, date string }{{a, anna, "2027-02-27"}, {a, anna, "2027-02-28"}, {a, ola, "2027-02-26"}, {b, ola, "2027-03-01"}} {
		if kept, err := activity.Take(ctx, s, acme, d.pc, agentproto.ActivitySend{Rev: 1, Day: agentproto.ActivityDay{Date: d.date, Employee: d.emp, ActiveMs: 1000}}, now); err != nil || !kept {
			t.Fatal(kept, err)
		}
	}
	all, err := activity.Machines(ctx, s, acme, nil)
	if err != nil || len(all) != 2 || all[0] != (activity.Machine{ID: a, People: 2, Last: "2027-02-28"}) || all[1] != (activity.Machine{ID: b, People: 1, Last: "2027-03-01"}) {
		t.Fatalf("%+v %v", all, err)
	}
	if one, err := activity.Machines(ctx, s, acme, []string{b}); err != nil || len(one) != 1 || one[0].ID != b {
		t.Fatalf("%+v %v", one, err)
	}
	if none, err := activity.Machines(ctx, s, acme, []string{}); err != nil || none != nil {
		t.Fatalf("%+v %v", none, err)
	}
}

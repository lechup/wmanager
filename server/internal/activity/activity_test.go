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
	bad := day(-1)
	if _, err := activity.Take(ctx, s, acme, pc, agentproto.ActivitySend{Rev: 1, Day: bad}, now); !errors.Is(err, activity.ErrDay) {
		t.Fatal("a bad day taken:", err)
	}
	if _, err := activity.Take(ctx, s, acme, pc, agentproto.ActivitySend{Rev: 0, Day: day(1)}, now); !errors.Is(err, activity.ErrDay) {
		t.Fatal("no rev taken:", err)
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
	if n := prune(time.Date(2027, 5, 31, 0, 0, 0, 0, time.UTC)); n != 2 || count() != 0 {
		t.Fatal("not pruned after its 90 days:", n)
	}
}

package computers_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

// A lost computer's addresses (v1.2, requirement 30): a row per change of address, its last time written at most
// every minute; ended by the computer's removal (or its found), kept 90 days after it; seen by administrators only.
func TestAddresses(t *testing.T) {
	ctx := context.Background()
	s := storetest.New(t)
	var acme, admin, person string
	pc := strings.Repeat("a1", 32)
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := tx.QueryRow(ctx, `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&acme); err != nil {
			return err
		}
		for _, a := range []struct {
			id    *string
			email string
			role  string
		}{{&admin, "admin@example.com", "admin"}, {&person, "person@example.com", "person"}} {
			if err := tx.QueryRow(ctx, `INSERT INTO accounts (email, password_hash) VALUES ($1, 'x') RETURNING id`, a.email).Scan(a.id); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `INSERT INTO memberships (account_id, company_id, role) VALUES ($1, $2, $3)`, *a.id, acme, a.role); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name, lost) VALUES ($1, $2, '\x00', 'PC-01', 'lock')`, pc, acme)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	c := computers.Computer{ID: pc, Company: acme, Name: "PC-01", Lost: "lock"}
	t0 := time.Now().UTC().Truncate(time.Second)
	for _, n := range []struct {
		addr string
		at   time.Time
	}{{"203.0.113.5", t0}, {"203.0.113.5", t0.Add(30 * time.Second)}, {"203.0.113.5", t0.Add(2 * time.Minute)},
		{"198.51.100.7", t0.Add(3 * time.Minute)}, {"203.0.113.5", t0.Add(4 * time.Minute)}, {"", t0.Add(5 * time.Minute)}} {
		if err := computers.NoteAddress(ctx, s, c, n.addr, n.at); err != nil {
			t.Fatal(err)
		}
	}
	as, err := computers.Addresses(ctx, s, admin, acme, pc, t0)
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, a := range as {
		got = append(got, a.Address+" "+a.FirstSeen.Sub(t0).String()+"-"+a.LastSeen.Sub(t0).String())
	}
	if strings.Join(got, ", ") != "203.0.113.5 4m0s-4m0s, 198.51.100.7 3m0s-3m0s, 203.0.113.5 0s-2m0s" {
		t.Fatalf("the addresses: %v", got)
	}
	if _, err := computers.Addresses(ctx, s, person, acme, pc, t0); err == nil {
		t.Fatal("a person sees them")
	}
	var seen int
	if err := s.Tx(ctx, store.Who{Account: person}, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM computer_addresses`).Scan(&seen)
	}); err != nil || seen != 0 {
		t.Fatalf("a person's transaction reads %d: %v", seen, err)
	}
	// Its requests at once, from a new address: one row
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := computers.NoteAddress(ctx, s, c, "192.0.2.9", t0.Add(6*time.Minute)); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if as, _ := computers.Addresses(ctx, s, admin, acme, pc, t0); len(as) != 4 || as[0].Address != "192.0.2.9" {
		t.Fatalf("at once: %+v", as)
	}
	// Removed: ended, still seen, by the company's addresses too; a request looked up before it leaves no row open;
	// gone 90 days after
	if err := computers.Remove(ctx, s, admin, acme, pc); err != nil {
		t.Fatal(err)
	}
	if err := computers.NoteAddress(ctx, s, c, "198.51.100.8", t0.Add(7*time.Minute)); err != nil {
		t.Fatal(err)
	}
	as, err = computers.Addresses(ctx, s, admin, acme, "", time.Now())
	if err != nil || len(as) != 4 || as[0].Ended == nil || as[3].Ended == nil {
		t.Fatalf("after its removal: %+v %v", as, err)
	}
	later := time.Now().Add(computers.AddressKeep + time.Hour)
	if as, err := computers.Addresses(ctx, s, admin, acme, "", later); err != nil || len(as) != 0 {
		t.Fatalf("90 days after: %+v %v", as, err)
	}
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error { return computers.PruneAddresses(ctx, tx, later) }); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM computer_addresses`).Scan(&n)
	}); err != nil || n != 0 {
		t.Fatalf("pruned: %d left, %v", n, err)
	}
}

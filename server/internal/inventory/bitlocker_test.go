package inventory_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/servertest"
)

const (
	keyA = "{52809F70-08C8-47BA-8FAC-8F2AA578A221}"
	keyB = "{EFE69284-D802-4BEB-8E6D-ECB8D08485BE}"
	pwA  = "000000-111111-222222-333333-444444-555555-666666-000011"
	pwB  = "000011-111111-222222-333333-444444-555555-666666-000000"
)

// A computer's recovery passwords: kept in place of those it gave before, all of them or none; its company's
// members see which, only its administrators a password, each showing in the audit log.
func TestBitLockerKeys(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme, other := srv.Company("Acme"), srv.Company("Other")
	admin := srv.Person("admin@acme.example", acme, "admin")
	member := srv.Person("member@acme.example", acme, "person")
	stranger := srv.Person("admin@other.example", other, "admin")
	_, pc := srv.EnrollComputer(admin, acme, "PC-01")

	held, err := srv.GiveBitLockerKeys(pc, []agentproto.BitLockerKey{{Drive: "D:", Protector: keyB, Password: pwB},
		{Drive: "C:", Protector: keyA, Password: pwA}})
	if err != nil || !slices.Equal(held, []string{keyA, keyB}) {
		t.Fatalf("held %v %v", held, err)
	}
	list, err := inventory.BitLockerKeysOf(ctx, srv.Store, member, acme, pc)
	if err != nil || len(list) != 2 || list[0].Drive != "C:" || list[0].Protector != keyA || list[0].GivenAt.IsZero() {
		t.Fatalf("a member's list %+v %v", list, err)
	}
	if list, _ := inventory.BitLockerKeysOf(ctx, srv.Store, stranger, acme, ""); len(list) != 0 {
		t.Fatalf("another company's administrator sees %+v", list)
	}

	// A set not in form: none of it kept, the keys held as they were
	for name, keys := range map[string][]agentproto.BitLockerKey{
		"twice":        {{Drive: "C:", Protector: keyA, Password: pwA}, {Drive: "D:", Protector: keyA, Password: pwA}},
		"no password":  {{Drive: "C:", Protector: keyA, Password: "123456"}},
		"no drive":     {{Drive: "C:\\", Protector: keyA, Password: pwA}},
		"no protector": {{Drive: "C:", Protector: "{a}", Password: pwA}},
	} {
		if _, err := srv.GiveBitLockerKeys(pc, keys); !errors.Is(err, inventory.ErrBitLockerKeys) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if held, _ := inventory.HeldBitLockerKeys(ctx, srv.Store, pc); !slices.Equal(held, []string{keyA, keyB}) {
		t.Fatalf("after sets refused: %v", held)
	}

	// Shown to an administrator, the showing audited; refused to a member and to another company
	k, pw, err := inventory.ShowBitLockerKey(ctx, srv.Store, admin, acme, pc, keyA, srv.Now())
	if err != nil || pw != pwA || k.Drive != "C:" {
		t.Fatalf("shown %+v %v", k, err)
	}
	recs, _, err := audit.Read(ctx, srv.Store, store.Who{Account: admin}, audit.CompanyChain(acme))
	if err != nil {
		t.Fatal(err)
	}
	last := recs[len(recs)-1].Entry
	if last.Action != "bitlocker.key_shown" || last.Actor != "account:"+admin || last.Details["protector"] != keyA ||
		last.Details["computer"] != pc || last.Details["drive"] != "C:" {
		t.Fatalf("audit %+v", last)
	}
	if _, _, err := inventory.ShowBitLockerKey(ctx, srv.Store, member, acme, pc, keyA, srv.Now()); !errors.Is(err, chains.ErrNotAdmin) {
		t.Fatalf("a member: %v", err)
	}
	if _, _, err := inventory.ShowBitLockerKey(ctx, srv.Store, stranger, other, pc, keyA, srv.Now()); !errors.Is(err, inventory.ErrNoBitLockerKey) {
		t.Fatalf("another company's computer: %v", err)
	}
	if _, _, err := inventory.ShowBitLockerKey(ctx, srv.Store, stranger, acme, pc, keyA, srv.Now()); !errors.Is(err, chains.ErrNotMember) {
		t.Fatalf("another company's administrator: %v", err)
	}

	// A drive it couldn't read (locked) keeps its key: D: not given, but unread
	if held, err := srv.GiveBitLockerKeys(pc, []agentproto.BitLockerKey{{Drive: "C:", Protector: keyA, Password: pwA}}, "D:"); err != nil ||
		!slices.Equal(held, []string{keyA, keyB}) {
		t.Fatalf("a drive unread: %v %v", held, err)
	}
	if _, err := srv.GiveBitLockerKeys(pc, nil, "C"); !errors.Is(err, inventory.ErrBitLockerKeys) {
		t.Fatalf("an unread drive not in form: %v", err)
	}
	// Too many, or no time of the read: refused
	many := make([]agentproto.BitLockerKey, agentproto.MaxBitLockerKeys+1)
	if _, err := srv.GiveBitLockerKeys(pc, many); !errors.Is(err, inventory.ErrBitLockerKeys) {
		t.Fatalf("too many: %v", err)
	}
	c, err := computers.Lookup(ctx, srv.Store, pc)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := inventory.TakeBitLockerKeys(ctx, srv.Store, c, nil, nil, time.Time{}, srv.Now()); !errors.Is(err, inventory.ErrBitLockerKeys) {
		t.Fatalf("no time of the read: %v", err)
	}
	// The time of a showing stays with the key given again
	if list, _ := inventory.BitLockerKeysOf(ctx, srv.Store, admin, acme, pc); len(list) != 2 || list[0].ShownAt.IsZero() || !list[1].ShownAt.IsZero() {
		t.Fatalf("shown: %+v", list)
	}
	// A time kept from a clock far ahead, then put right, holds no later set off
	if _, err := inventory.TakeBitLockerKeys(ctx, srv.Store, c, []agentproto.BitLockerKey{{Drive: "C:", Protector: keyA, Password: pwA},
		{Drive: "D:", Protector: keyB, Password: pwB}}, nil, srv.Now().Add(240*time.Hour), srv.Now()); err != nil {
		t.Fatal(err)
	}
	srv.Advance(time.Second)
	if held, err := inventory.TakeBitLockerKeys(ctx, srv.Store, c, []agentproto.BitLockerKey{{Drive: "C:", Protector: keyA, Password: pwA}},
		nil, srv.Now(), srv.Now()); err != nil || !slices.Equal(held, []string{keyA}) {
		t.Fatalf("after a clock ahead: %v %v", held, err)
	}
	if _, err := inventory.TakeBitLockerKeys(ctx, srv.Store, c, []agentproto.BitLockerKey{{Drive: "C:", Protector: keyA, Password: pwA},
		{Drive: "D:", Protector: keyB, Password: pwB}}, nil, srv.Now(), srv.Now()); err != nil {
		t.Fatal(err)
	}
	// A set read before the one taken last (sends crossing) changes nothing: answered with what is held
	if held, err := inventory.TakeBitLockerKeys(ctx, srv.Store, c, nil, nil, srv.Now().Add(-time.Minute), srv.Now()); err != nil ||
		!slices.Equal(held, []string{keyA, keyB}) {
		t.Fatalf("an older read: %v %v", held, err)
	}
	// The next set replaces it: a key the computer no longer has goes, its password with it
	srv.Advance(time.Hour)
	if held, err := srv.GiveBitLockerKeys(pc, []agentproto.BitLockerKey{{Drive: "C:", Protector: keyA, Password: pwA}}); err != nil ||
		!slices.Equal(held, []string{keyA}) {
		t.Fatalf("replaced: %v %v", held, err)
	}
	if _, _, err := inventory.ShowBitLockerKey(ctx, srv.Store, admin, acme, pc, keyB, srv.Now()); !errors.Is(err, inventory.ErrNoBitLockerKey) {
		t.Fatalf("a key gone: %v", err)
	}
	if after, _ := inventory.BitLockerKeysOf(ctx, srv.Store, admin, acme, pc); len(after) != 1 || !after[0].GivenAt.Equal(list[0].GivenAt) ||
		after[0].ShownAt.IsZero() {
		t.Fatalf("a key given again keeps when it came: %+v, first %v", after, list[0].GivenAt)
	}
}

// Which keys an inventory names that the server doesn't hold, and drives with protection on that name none.
func TestKeyMissing(t *testing.T) {
	bl := map[string]any{
		"C:": map[string]any{"protection": "on", "protectors": map[string]any{"{tpm}": "tpm", "{52809f70-08c8-47ba-8fac-8f2aa578a221}": "recovery password"}},
		"D:": map[string]any{"protection": "off", "protectors": map[string]any{}},
	}
	if inventory.KeyMissing(bl, []string{keyA}) {
		t.Error("held, named in lower case: missing")
	}
	if !inventory.KeyMissing(bl, nil) {
		t.Error("not held: not missing")
	}
	bl["E:"] = map[string]any{"protection": "on", "protectors": map[string]any{"{tpm}": "tpm"}}
	if !inventory.KeyMissing(bl, []string{keyA}) {
		t.Error("a protected drive without a recovery password: not missing")
	}
	named, without := inventory.RecoveryPasswordsOf(map[string]any{"bitlocker": bl})
	if len(named) != 1 || named[0].Protector != keyA || named[0].Drive != "C:" || !slices.Equal(without, []string{"E:"}) {
		t.Fatalf("%+v %v", named, without)
	}
	if inventory.KeyMissing(nil, nil) {
		t.Error("no report: missing")
	}
}

package agent

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/servertest"
	"github.com/lechup/wmanager/verify"
)

// The recovery keys through the agent's API (v1.2, requirement 27): a computer's set in place of the one before,
// answered with the ids the server holds; a set not in form refused, nothing of it kept; and each poll of an agent
// of v1.2 says which ids the server holds, so the agent gives its keys again when one is missing.
func TestBitLockerKeysAPI(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	const keyA, keyB = "{52809F70-08C8-47BA-8FAC-8F2AA578A221}", "{EFE69284-D802-4BEB-8E6D-ECB8D08485BE}"
	const pw = "000000-111111-222222-333333-444444-555555-666666-000011"
	poll := func() []string {
		t.Helper()
		n, err := a.Client.Poll(ctx, len(a.Held.Lists), verify.Position{Admins: a.Held.Admins, Serial: a.Held.Serial}, "",
			verify.Position{}, -1, -1, -1)
		if err != nil {
			t.Fatal(err)
		}
		return n.BitLockerHeld
	}
	if held := poll(); held == nil || len(held) != 0 {
		t.Fatalf("none held, said: %#v", held)
	}
	held, err := a.Client.SendBitLockerKeys(ctx, []agentproto.BitLockerKey{{Drive: "D:", Protector: keyB, Password: pw},
		{Drive: "C:", Protector: keyA, Password: pw}}, nil, srv.Now())
	if err != nil || !slices.Equal(held, []string{keyA, keyB}) {
		t.Fatalf("given: %v %v", held, err)
	}
	if held := poll(); !slices.Equal(held, []string{keyA, keyB}) {
		t.Fatalf("polled: %v", held)
	}
	// A set the server won't take: refused (400, so the agent doesn't give it again as it is), the keys as they were
	_, err = a.Client.SendBitLockerKeys(ctx, []agentproto.BitLockerKey{{Drive: "C:", Protector: keyA, Password: "123"}}, nil, srv.Now())
	if err == nil || !strings.Contains(err.Error(), "not a recovery password") || strings.Contains(err.Error(), "123") {
		t.Fatalf("refused: %v", err)
	}
	// A drive it couldn't read keeps its key, over the API too
	held, err = a.Client.SendBitLockerKeys(ctx, []agentproto.BitLockerKey{{Drive: "C:", Protector: keyA, Password: pw}}, []string{"D:"},
		srv.Now().Add(time.Second))
	if err != nil || !slices.Equal(held, []string{keyA, keyB}) {
		t.Fatalf("D: unread: %v %v", held, err)
	}
	// The server lost them (a backup restored): the poll says so
	srv.Advance(2 * time.Second) // a set read later than the one taken last
	if _, err := srv.GiveBitLockerKeys(a.Identity.Computer, nil); err != nil {
		t.Fatal(err)
	}
	if held := poll(); held == nil || len(held) != 0 {
		t.Fatalf("lost, said: %#v", held)
	}
}

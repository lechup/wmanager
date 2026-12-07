package agent

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/servertest"
)

// A computer's security events on the server (v1.2, requirement 29): kept once by their record; at most 600 an hour,
// the rest counted by kind with those the computer dropped; the stretches lost kept; a send with one event not in
// form refused whole.
func TestSecurityEventsSend(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	pc := a.Identity.Computer
	now := srv.Now()
	ev := func(rec int64, kind string) agentproto.SecurityEvent {
		e := agentproto.SecurityEvent{Kind: kind, At: now.Add(-time.Minute), Log: "Security", ID: 4625, Record: rec, Fields: map[string]string{}}
		switch kind {
		case agentproto.EventAdmins:
			e.ID, e.Fields = 4732, map[string]string{"action": "added", "member": "OFFICE-03\\\\anna", "member_sid": "S-1-5-21-1-2-3-1001", "by": "OFFICE-03\\\\tester"}
		case agentproto.EventSignInFailed:
			e.Fields = map[string]string{"account": "anna", "logon_type": "2", "status": "0xc000006d", "sub_status": "0xc000006a"}
		}
		return e
	}
	kept, dropped, err := a.Client.SendEvents(ctx, []agentproto.SecurityEvent{ev(1, agentproto.EventAdmins), ev(2, agentproto.EventSignInFailed)},
		map[string]int{agentproto.EventSignInFailed: 5}, []agentproto.LostEvents{{Log: "Security", From: 100, To: 900}})
	if err != nil || kept != 2 || dropped[agentproto.EventSignInFailed] != 5 {
		t.Fatalf("the send: %d %v %v", kept, dropped, err)
	}
	// Given again: kept once
	if kept, _, err := a.Client.SendEvents(ctx, []agentproto.SecurityEvent{ev(1, agentproto.EventAdmins)}, nil, nil); err != nil || kept != 0 {
		t.Fatalf("given again: %d %v", kept, err)
	}
	// Over 600 an hour: the rest counted
	var many []agentproto.SecurityEvent
	for i := range agentproto.MaxEventsBatch {
		many = append(many, ev(int64(10+i), agentproto.EventSignInFailed))
	}
	if kept, _, err := a.Client.SendEvents(ctx, many, nil, nil); err != nil || kept != agentproto.MaxEventsBatch {
		t.Fatalf("500: %d %v", kept, err)
	}
	many = many[:0]
	for i := range 200 {
		many = append(many, ev(int64(1000+i), agentproto.EventSignInFailed))
	}
	kept, dropped, err = a.Client.SendEvents(ctx, many, nil, nil)
	if err != nil || kept != agentproto.MaxEventsHour-agentproto.MaxEventsBatch-2 || dropped[agentproto.EventSignInFailed] != 200-kept {
		t.Fatalf("over the hour's limit: %d %v %v", kept, dropped, err)
	}
	evs, drops, gaps := srv.SecurityEvents(pc)
	if len(evs) != agentproto.MaxEventsHour || evs[1] != "admins" || drops["signin_failed"] != 5+200-kept ||
		strings.Join(gaps, ",") != "Security 100-900" {
		t.Fatalf("kept: %d events, %v, %v", len(evs), drops, gaps)
	}
	// One not in form: none of the send kept
	bad := ev(5000, agentproto.EventSignInFailed)
	bad.Fields["password"] = "hunter2"
	if _, _, err := a.Client.SendEvents(ctx, []agentproto.SecurityEvent{ev(5001, agentproto.EventAdmins), bad}, nil, nil); client.Status(err) != http.StatusBadRequest ||
		strings.Contains(fmt.Sprint(err), "hunter2") {
		t.Fatalf("a field not in form: %v", err)
	}
	if evs, _, _ := srv.SecurityEvents(pc); evs[5001] != "" {
		t.Fatal("a refused send kept in part")
	}
}

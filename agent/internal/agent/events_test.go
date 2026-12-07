package agent

import (
	"context"
	"encoding/json/v2"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lechup/wmanager/agent/internal/client"
	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/servertest"
)

// A computer's security events on the server (v1.2, requirement 29): kept once by their record; at most 600 an hour,
// the rest (new to the server) counted by kind with those the computer dropped; the stretches lost kept; a send given
// again (its answer lost) counting nothing twice; a send with one event not in form refused whole; the new events
// passed to Loki after the answer, at the time the server took them (their own in the line), a Loki down refusing
// nothing.
func TestSecurityEventsSend(t *testing.T) {
	ctx := context.Background()
	srv := servertest.New(t)
	acme := newCompany(t, srv, "Acme")
	a := enrolled(t, acme)
	pc := a.Identity.Computer
	var mu sync.Mutex
	var pushed []string
	down := false
	loki := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		defer mu.Unlock()
		if down {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		pushed = append(pushed, string(b))
		w.WriteHeader(http.StatusNoContent)
	}))
	defer loki.Close()
	srv.SetLoki(loki.URL)
	now := srv.Now()
	ev := func(rec int64, kind string) agentproto.SecurityEvent {
		e := agentproto.SecurityEvent{Kind: kind, At: now.Add(-30 * 24 * time.Hour), Log: "Security", ID: 4625, Record: rec,
			Fields: map[string]string{"account": "anna", "logon_type": "2", "status": "0xc000006d", "sub_status": "0xc000006a"}}
		if kind == agentproto.EventAdmins {
			e.ID, e.Fields = 4732, map[string]string{"action": "added", "member": `OFFICE-03\anna`, "member_sid": "S-1-5-21-1-2-3-1001", "by": `OFFICE-03\tester`}
		}
		return e
	}
	send := func(id string, evs []agentproto.SecurityEvent, dropped map[string]int, lost []agentproto.LostEvents) (int, map[string]int) {
		t.Helper()
		kept, dr, err := a.Client.SendEvents(ctx, fmt.Sprintf("%032x", id), evs, dropped, lost)
		if err != nil {
			t.Fatal(err)
		}
		return kept, dr
	}
	first := []agentproto.SecurityEvent{ev(1, agentproto.EventAdmins), ev(2, agentproto.EventSignInFailed)}
	gap := []agentproto.LostEvents{{Log: "Security", From: 100, To: 900}}
	if kept, dr := send("1", first, map[string]int{agentproto.EventSignInFailed: 5}, gap); kept != 2 || dr[agentproto.EventSignInFailed] != 5 {
		t.Fatalf("the send: %d %v", kept, dr)
	}
	// Given again, its answer lost: nothing counted twice
	if kept, dr := send("1", first, map[string]int{agentproto.EventSignInFailed: 5}, gap); kept != 0 || dr[agentproto.EventSignInFailed] != 0 {
		t.Fatalf("given again: %d %v", kept, dr)
	}
	// Loki got the two, at the time the server took them, their own in the line, labelled by the server
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(pushed)
		mu.Unlock()
		if n >= 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	mu.Lock()
	if len(pushed) != 1 || !strings.Contains(pushed[0], `"job":"security-events"`) || !strings.Contains(pushed[0], `"host":"office-03"`) ||
		!strings.Contains(pushed[0], `"computer":"`+pc+`"`) || !strings.Contains(pushed[0], fmt.Sprint(now.Truncate(time.Second).Unix())[:6]) {
		t.Fatalf("pushed: %q", pushed)
	}
	var batch struct {
		Streams []struct {
			Values [][2]string `json:"values"`
		} `json:"streams"`
	}
	if err := json.Unmarshal([]byte(pushed[0]), &batch); err != nil || len(batch.Streams) != 2 ||
		!strings.HasPrefix(batch.Streams[0].Values[0][0], fmt.Sprint(now.Unix())[:8]) || !strings.Contains(batch.Streams[0].Values[0][1], `"at":"`) {
		t.Fatalf("the batch: %+v %v", batch, err)
	}
	down = true // the next ones refused by Loki: kept here all the same
	mu.Unlock()
	// Over 600 an hour: the rest counted; given again, those kept not counted
	var many []agentproto.SecurityEvent
	for i := range agentproto.MaxEventsBatch {
		many = append(many, ev(int64(10+i), agentproto.EventSignInFailed))
	}
	if kept, _ := send("2", many, nil, nil); kept != agentproto.MaxEventsBatch {
		t.Fatalf("500: %d", kept)
	}
	more := many[:0:0]
	for i := range 200 {
		more = append(more, ev(int64(1000+i), agentproto.EventSignInFailed))
	}
	kept, dr := send("3", more, nil, nil)
	if want := agentproto.MaxEventsHour - agentproto.MaxEventsBatch - 2; kept != want || dr[agentproto.EventSignInFailed] != 200-want {
		t.Fatalf("over the hour's limit: %d %v", kept, dr)
	}
	if kept, dr := send("4", append(many[:10:10], more[:5]...), nil, nil); kept != 0 || dr[agentproto.EventSignInFailed] != 0 {
		t.Fatalf("kept ones given again over the limit: %d %v", kept, dr)
	}
	evs, drops, gaps := srv.SecurityEvents(pc)
	if len(evs) != agentproto.MaxEventsHour || evs[1] != "admins" || drops["signin_failed"] != 5+200-kept ||
		strings.Join(gaps, ",") != "Security 100-900" {
		t.Fatalf("kept: %d events, %v, %v", len(evs), drops, gaps)
	}
	// Refused whole: a field not in form (its value not said back), a send's id not one, a stretch past the records
	bad := ev(5000, agentproto.EventSignInFailed)
	bad.Fields["password"] = "hunter2"
	for name, try := range map[string]func() error{
		"a field": func() error {
			_, _, err := a.Client.SendEvents(ctx, fmt.Sprintf("%032x", 5), []agentproto.SecurityEvent{ev(5001, agentproto.EventAdmins), bad}, nil, nil)
			return err
		},
		"a send's id": func() error {
			_, _, err := a.Client.SendEvents(ctx, "x", []agentproto.SecurityEvent{ev(5001, agentproto.EventAdmins)}, nil, nil)
			return err
		},
		"a stretch": func() error {
			_, _, err := a.Client.SendEvents(ctx, fmt.Sprintf("%032x", 6), nil, nil,
				[]agentproto.LostEvents{{Log: "Security", From: 1, To: agentproto.MaxRecord + 1}})
			return err
		},
	} {
		if err := try(); client.Status(err) != http.StatusBadRequest || strings.Contains(fmt.Sprint(err), "hunter2") {
			t.Errorf("%s: %v", name, err)
		}
	}
	if evs, _, _ := srv.SecurityEvents(pc); evs[5001] != "" {
		t.Fatal("a refused send kept in part")
	}
}

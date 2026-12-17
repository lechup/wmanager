package agent

import (
	"errors"
	"io"
	"log/slog"
	"reflect"
	"testing"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/verify"
)

// The signed networks the poll tells (v1.4, part 2e): read from the adapters against the held state's networks, once a
// minute at most (sooner for another state), with the computer's power; none for a state without networks (the
// adapters not read), an isolated computer, or adapters or isolation that can't be read.
func TestInNetworks(t *testing.T) {
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	reads := 0
	adapters := map[string]agentproto.Adapter{"00:16:3e:00:00:01": {Kind: agentproto.AdapterCable,
		IPv4: []string{"192.168.10.23/24"}, Gateway: "192.168.10.1", GatewayMAC: "00:16:3e:77:00:01"}}
	var readErr, isoErr error
	isolated, mains := false, false
	a := &Agent{Log: slog.New(slog.NewTextHandler(io.Discard, nil)), Clock: func() time.Time { return now },
		ReadAdapters: func() (map[string]agentproto.Adapter, error) { reads++; return adapters, readErr },
		OnMains:      func() (bool, error) { return mains, nil },
		Isolated:     func() (bool, error) { return isolated, isoErr }}
	office := verify.Network{ID: "3fba6824-e7fc-4543-a054-3f16f66d0167", Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01"}
	held := func(nets ...verify.Network) { a.view.Store(&heldView{state: &verify.State{Networks: nets}}) }
	none := &agentproto.Now{Networks: []agentproto.InNetwork{}}
	if got := a.inNetworks(); !reflect.DeepEqual(got, &agentproto.Now{Networks: []agentproto.InNetwork{}}) || reads != 0 {
		t.Fatalf("no state held: %+v %d", got, reads)
	}
	held()
	if got := a.inNetworks(); len(got.Networks) != 0 || reads != 0 {
		t.Fatalf("a state without networks: %+v %d", got, reads)
	}
	held(office)
	if got := a.inNetworks(); !reflect.DeepEqual(got, &agentproto.Now{Networks: []agentproto.InNetwork{{ID: office.ID, Cable: true}}}) || reads != 1 {
		t.Fatalf("in the office, on a battery: %+v %d", got, reads)
	}
	mains = true
	now = now.Add(30 * time.Second)
	if got := a.inNetworks(); got.Mains || reads != 1 {
		t.Fatalf("read again within a minute: %+v %d", got, reads)
	}
	now = now.Add(31 * time.Second)
	if got := a.inNetworks(); !got.Mains || reads != 2 {
		t.Fatalf("a minute on: %+v %d", got, reads)
	}
	held(office) // another state: read again at once
	if a.inNetworks(); reads != 3 {
		t.Fatalf("another state: %d", reads)
	}
	now = now.Add(-time.Hour) // the clock put back: read again
	if a.inNetworks(); reads != 4 {
		t.Fatalf("the clock put back: %d", reads)
	}
	for name, set := range map[string]func(){
		"isolated":            func() { isolated = true },
		"isolation not known": func() { isoErr = errors.New("not trusted") },
		"adapters not read":   func() { readErr = errors.New("GetAdaptersAddresses") },
	} {
		isolated, isoErr, readErr = false, nil, nil
		set()
		now = now.Add(NetworksEvery)
		if got := a.inNetworks(); !reflect.DeepEqual(got, none) {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

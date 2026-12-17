package agentproto

import (
	"reflect"
	"strings"
	"testing"

	"github.com/lechup/wmanager/verify"
)

func TestInNetworks(t *testing.T) {
	office := verify.Network{ID: "3fba6824-e7fc-4543-a054-3f16f66d0167", Subnet: "192.168.10.0/24", GatewayMAC: "00:16:3e:77:00:01"}
	wifi := verify.Network{ID: "0c3cd4f1-6a43-4a43-9d0f-5f1b8b2f1a01", Subnet: "10.0.0.0/24", GatewayMAC: "00:16:3e:77:00:02"}
	home := verify.Network{ID: "9d1e3a4b-5c6d-4e7f-8a9b-0c1d2e3f4a5b", Subnet: "192.168.1.0/24", GatewayMAC: "00:16:3e:77:00:03"}
	adapters := map[string]Adapter{
		"00:16:3e:00:00:01": {Kind: AdapterWiFi, IPv4: []string{"192.168.10.23/24"}, Gateway: "192.168.10.1", GatewayMAC: "00:16:3e:77:00:01"},
		"00:16:3e:00:00:02": {Kind: AdapterCable, IPv4: []string{"10.0.0.7/24", "192.168.10.24/24"}, Gateway: "10.0.0.1", GatewayMAC: "00:16:3e:77:00:01"},
		// the same subnet as at home, behind another router: not home's
		"00:16:3e:00:00:03": {Kind: AdapterCable, IPv4: []string{"192.168.1.5/24"}, Gateway: "192.168.1.1", GatewayMAC: "00:16:3e:77:00:09"},
		// home's router's MAC address, but no address in its subnet
		"00:16:3e:00:00:04": {Kind: AdapterCable, IPv4: []string{"172.16.0.5/16"}, Gateway: "172.16.0.1", GatewayMAC: "00:16:3e:77:00:03"},
	}
	got := InNetworks([]verify.Network{wifi, home, office}, adapters)
	// wifi's subnet on a cable, but behind office's router; office through Wi-Fi and a cable
	if want := []InNetwork{{ID: office.ID, Cable: true}}; !reflect.DeepEqual(got, want) {
		t.Fatalf("%+v", got)
	}
	delete(adapters, "00:16:3e:00:00:02")
	if got := InNetworks([]verify.Network{office}, adapters); !reflect.DeepEqual(got, []InNetwork{{ID: office.ID}}) {
		t.Fatalf("through Wi-Fi only: %+v", got)
	}
	if got := InNetworks(nil, adapters); got == nil || len(got) != 0 {
		t.Fatalf("no networks: %#v", got)
	}
}

func TestNetworksParam(t *testing.T) {
	in := []InNetwork{{ID: "3fba6824-e7fc-4543-a054-3f16f66d0167", Cable: true}, {ID: "0c3cd4f1-6a43-4a43-9d0f-5f1b8b2f1a01"}}
	s := NetworksParam(in)
	if s != "3fba6824-e7fc-4543-a054-3f16f66d0167:cable,0c3cd4f1-6a43-4a43-9d0f-5f1b8b2f1a01:wifi" {
		t.Fatal(s)
	}
	if got, err := ParseNetworks(s); err != nil || !reflect.DeepEqual(got, in) {
		t.Fatalf("%+v %v", got, err)
	}
	if got, err := ParseNetworks(""); err != nil || got == nil || len(got) != 0 || NetworksParam(nil) != "" {
		t.Fatalf("none: %#v %v", got, err)
	}
	id := "3fba6824-e7fc-4543-a054-3f16f66d0167"
	many := strings.TrimSuffix(strings.Repeat(id+":wifi,", verify.MaxNetworks+1), ",")
	for _, bad := range []string{id, id + ":", id + ":vpn", strings.ToUpper(id) + ":wifi", id + ":wifi," + id + ":cable",
		"3fba6824:wifi", id + ":wifi,", ",", many} {
		if _, err := ParseNetworks(bad); err == nil {
			t.Errorf("taken: %.80q", bad)
		}
	}
}

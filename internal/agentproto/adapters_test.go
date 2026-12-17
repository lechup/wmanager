package agentproto

import "testing"

func TestNormalMAC(t *testing.T) {
	for in, want := range map[string]string{"00-16-3E-77-01-22": "00:16:3e:77:01:22", "00:16:3e:77:01:22": "00:16:3e:77:01:22",
		"ff:ff:ff:ff:ff:ff": "", "01:00:5e:00:00:fb": "", "00:00:00:00:00:00": "", "00:16:3e:77:01": "", "x": "",
		"00:16:3e:77:01:22:33:44": ""} {
		if got, ok := NormalMAC(in); got != want || ok != (want != "") {
			t.Errorf("%s: %q %v", in, got, ok)
		}
	}
}

func TestAdapterValid(t *testing.T) {
	good := Adapter{Kind: AdapterWiFi, IPv4: []string{"10.0.0.5/24", "10.0.1.5/16"}, Gateway: "10.0.0.1",
		GatewayMAC: "00:16:3e:77:00:01", DNSSuffix: "lan", SSID: "Biuro �"}
	if !good.Valid() || !(Adapter{Kind: AdapterCable, IPv4: []string{}}).Valid() {
		t.Fatal("a good adapter refused")
	}
	for name, change := range map[string]func(*Adapter){
		"kind":        func(a *Adapter) { a.Kind = "vpn" },
		"IPv6":        func(a *Adapter) { a.IPv4 = []string{"fe80::1/64"} },
		"no prefix":   func(a *Adapter) { a.IPv4 = []string{"10.0.0.5"} },
		"addresses":   func(a *Adapter) { a.IPv4 = make([]string, MaxAddresses+1); fill(a.IPv4) },
		"gateway":     func(a *Adapter) { a.Gateway = "router" },
		"gateway MAC": func(a *Adapter) { a.GatewayMAC = "00-16-3E-77-00-01" },
		"broadcast":   func(a *Adapter) { a.GatewayMAC = "ff:ff:ff:ff:ff:ff" },
		"SSID":        func(a *Adapter) { a.SSID = string(make([]byte, 97)) },
		"SSID UTF-8":  func(a *Adapter) { a.SSID = "\xff" },
		"DNS suffix":  func(a *Adapter) { a.DNSSuffix = string(make([]byte, 256)) },
	} {
		a := good
		a.IPv4 = append([]string(nil), good.IPv4...)
		change(&a)
		if a.Valid() {
			t.Errorf("%s: taken", name)
		}
	}
}

func fill(s []string) {
	for i := range s {
		s[i] = "10.0.0.5/24"
	}
}

package oui_test

import (
	"testing"

	"github.com/lechup/wmanager/server/internal/oui"
)

// A MAC address's maker by its longest prefix: MA-S, then MA-M, then MA-L; none for a random address, the IEEE's own
// blocks, or what isn't a MAC address.
func TestMaker(t *testing.T) {
	if n := oui.Count(); n < 40000 {
		t.Fatalf("the list has %d prefixes", n)
	}
	for mac, want := range map[string]string{
		"00:80:77:12:34:56": "Brother industries, LTD.", // MA-L
		"00-80-77-12-34-56": "Brother industries, LTD.",
		"008077123456":      "Brother industries, LTD.",
		"00:16:3E:00:00:05": "Xensource, Inc.",
		"00:55:da:01:02:03": "Shinko Technos co.,ltd.",   // MA-M
		"70:b3:d5:00:10:00": "SOREDI touch systems GmbH", // MA-S
		"70:b3:d5:00:20:00": "Gogo BA",
		"70:b3:d5:ff:ff:ff": "", // the IEEE's block, its MA-S not assigned (or not listed)
		"02:80:77:12:34:56": "", // random
		"0a:16:3e:00:00:05": "",
		"00:80:77:12:34":    "",
		"00:80:77:12:34:5g": "",
		"00:80:7712:34:56:": "",
		"":                  "",
	} {
		if got := oui.Maker(mac); got != want {
			t.Errorf("%q: %q, not %q", mac, got, want)
		}
	}
}

func BenchmarkMaker(b *testing.B) {
	oui.Maker("00:80:77:12:34:56")
	for b.Loop() {
		oui.Maker("70:b3:d5:00:10:00")
	}
}

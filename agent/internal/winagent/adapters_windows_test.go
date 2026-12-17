package winagent

import (
	"testing"

	"github.com/lechup/wmanager/internal/agentproto"
)

// The adapters this Windows has, as the agent gives them: each one's MAC address and values as the server takes them.
func TestReadAdapters(t *testing.T) {
	got, err := ReadAdapters()
	if err != nil {
		t.Fatal(err)
	}
	for mac, a := range got {
		if m, ok := agentproto.NormalMAC(mac); !ok || m != mac || !a.Valid() {
			t.Errorf("%s: %+v", mac, a)
		}
		t.Logf("%s: %+v", mac, a)
	}
}

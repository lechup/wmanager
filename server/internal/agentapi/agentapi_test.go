package agentapi

import "testing"

// A computer fetches MaxSends files at once, the server sends MaxSending.
func TestSendSlots(t *testing.T) {
	a := &API{}
	var releases []func()
	for range MaxSends {
		r, ok := a.sendSlot("pc")
		if !ok {
			t.Fatal("a slot refused")
		}
		releases = append(releases, r)
	}
	if _, ok := a.sendSlot("pc"); ok {
		t.Fatal("one file too many for a computer")
	}
	releases[0]()
	if r, ok := a.sendSlot("pc"); !ok {
		t.Fatal("a slot freed isn't given again")
	} else {
		r()
	}
	releases[1]()
	for i := range MaxSending {
		if _, ok := a.sendSlot(string(rune('a'+i%26)) + string(rune('A'+i/26))); !ok {
			t.Fatalf("slot %d refused", i)
		}
	}
	if _, ok := a.sendSlot("another"); ok {
		t.Fatal("one file too many for the server")
	}
}

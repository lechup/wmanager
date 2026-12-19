package agentproto

import (
	"strings"
	"testing"
)

// A computer's own BIOS password (v1.4, part 33c): 12 of the letters typed alike on QWERTY, QWERTZ and AZERTY, each
// drawn alike; its id random; one not so refused.
func TestBIOSPassword(t *testing.T) {
	seen := map[rune]int{}
	ids := map[string]bool{}
	for range 2000 {
		p, err := NewBIOSPassword()
		if err != nil {
			t.Fatal(err)
		}
		if !p.Valid() || ids[p.ID] {
			t.Fatalf("%+v", p)
		}
		ids[p.ID] = true
		for _, r := range p.Password {
			seen[r]++
		}
	}
	// 24000 letters over 17: about 1412 each; far from it would be a skew
	for _, r := range BIOSPasswordLetters {
		if n := seen[r]; n < 1150 || n > 1700 {
			t.Errorf("%c: %d", r, n)
		}
	}
	if len(seen) != len(BIOSPasswordLetters) || strings.ContainsAny(BIOSPasswordLetters, "ailmoqwyz0123456789") {
		t.Errorf("letters: %v", seen)
	}
	good := BIOSPassword{ID: strings.Repeat("0a", 16), Password: "bcdefghjknpr"}
	if !good.Valid() {
		t.Fatal("a good one")
	}
	for name, p := range map[string]BIOSPassword{
		"short":        {ID: good.ID, Password: "bcdefghjknp"},
		"long":         {ID: good.ID, Password: "bcdefghjknprs"},
		"an a":         {ID: good.ID, Password: "acdefghjknpr"},
		"upper case":   {ID: good.ID, Password: "Bcdefghjknpr"},
		"a digit":      {ID: good.ID, Password: "1cdefghjknpr"},
		"not ASCII":    {ID: good.ID, Password: "ßcdefghjknp"},
		"id short":     {ID: strings.Repeat("0a", 15), Password: good.Password},
		"id uppercase": {ID: strings.Repeat("0A", 16), Password: good.Password},
		"no id":        {ID: "", Password: good.Password},
	} {
		if p.Valid() {
			t.Errorf("%s: valid", name)
		}
	}
}

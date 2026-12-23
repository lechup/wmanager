package agentproto

import (
	"strings"
	"testing"
)

func TestBIOSUpdateStateValid(t *testing.T) {
	good := func() BIOSUpdateState {
		return BIOSUpdateState{State: "later", Version: "1.41.0", OutcomeAt: "2026-12-23T02:10:00Z",
			Outcome: "not installed for now: its notice again in the next window"}
	}
	if !good().Valid() {
		t.Fatal("a good one refused")
	}
	for _, s := range BIOSUpdateStates {
		if !(BIOSUpdateState{State: s}).Valid() {
			t.Errorf("%s alone refused", s)
		}
	}
	if s := (BIOSUpdateState{State: "dropped", Outcome: strings.Repeat("é", MaxBIOSUpdateOutcome/2),
		OutcomeAt: "2026-12-23T03:10:00+01:00"}); !s.Valid() {
		t.Error("the longest outcome refused")
	}
	for name, change := range map[string]func(*BIOSUpdateState){
		"no state":          func(s *BIOSUpdateState) { s.State = "" },
		"another state":     func(s *BIOSUpdateState) { s.State = "waiting" },
		"a long version":    func(s *BIOSUpdateState) { s.Version = strings.Repeat("x", MaxFirmwareText+1) },
		"a long outcome":    func(s *BIOSUpdateState) { s.Outcome = strings.Repeat("x", MaxBIOSUpdateOutcome+1) },
		"not UTF-8":         func(s *BIOSUpdateState) { s.Outcome = "\xff" },
		"a version not UTF": func(s *BIOSUpdateState) { s.Version = "\xff" },
		"no time":           func(s *BIOSUpdateState) { s.OutcomeAt = "" },
		"a time alone":      func(s *BIOSUpdateState) { s.Outcome = "" },
		"a time of another": func(s *BIOSUpdateState) { s.OutcomeAt = "2026-12-23 02:10" },
		"a NUL":             func(s *BIOSUpdateState) { s.Outcome = "UTF-16\x00read as bytes" },
		"a NUL in version":  func(s *BIOSUpdateState) { s.Version = "1.41\x00" },
	} {
		s := good()
		change(&s)
		if s.Valid() {
			t.Errorf("%s: taken", name)
		}
	}
}

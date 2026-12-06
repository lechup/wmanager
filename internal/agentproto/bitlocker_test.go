package agentproto

import "testing"

func TestBitLockerForms(t *testing.T) {
	for p, ok := range map[string]bool{
		"000000-111111-222222-333333-444444-555555-666666-000011": true,
		"000000-111111-222222-333333-444444-555555-666666-000012": false, // not a multiple of 11
		"720896-111111-222222-333333-444444-555555-666666-000011": false, // above what a group can be
		"000000-111111-222222-333333-444444-555555-666666":        false,
		"000000111111222222333333444444555555666666000011":        false,
		"+00000-111111-222222-333333-444444-555555-666666-000011": false,
		"": false,
	} {
		if ValidRecoveryPassword(p) != ok {
			t.Errorf("ValidRecoveryPassword(%q) != %v", p, ok)
		}
	}
	for id, ok := range map[string]bool{
		"{52809F70-08C8-47BA-8FAC-8F2AA578A221}": true,
		"{52809f70-08c8-47ba-8fac-8f2aa578a221}": false, // NormalProtector makes it upper case
		"52809F70-08C8-47BA-8FAC-8F2AA578A221":   false,
		"{52809F70-08C8-47BA-8FAC}":              false,
	} {
		if ValidProtector(id) != ok {
			t.Errorf("ValidProtector(%q) != %v", id, ok)
		}
	}
	if !ValidProtector(NormalProtector(" {52809f70-08c8-47ba-8fac-8f2aa578a221} ")) {
		t.Error("NormalProtector")
	}
	for d, ok := range map[string]bool{"C:": true, "D:": true, "c:": false, "C": false, "C:\\": false, "CD:": false} {
		if ValidDrive(d) != ok {
			t.Errorf("ValidDrive(%q) != %v", d, ok)
		}
	}
}

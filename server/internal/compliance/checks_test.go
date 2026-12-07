package compliance

import (
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/internal/inventory"
)

var now = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

// A computer that passes every check, and each check failed or unknown on its own.
func TestEvaluate(t *testing.T) {
	good := func() Facts {
		return Facts{
			Inventory: map[string]any{
				"system":       map[string]any{"build": "26200.7462", "edition": "Professional"},
				"security":     map[string]any{"tpm_present": true, "secure_boot": "on", "firewall": map[string]any{"Domain": true, "Private": true, "Public": true}},
				"bitlocker":    map[string]any{"C:": map[string]any{"type": "system", "protection": "on", "protectors": map[string]any{"{A}": "recovery password", "{B}": "tpm"}}},
				"defender":     map[string]any{"mode": "Normal", "realtime": true},
				"local_admins": []any{`OFFICE-01\Administrator`, `ACME\Domain Admins`},
			},
			Now:         map[string]any{"defender": map[string]any{"signature_age_days": 1.0}, "updates": map[string]any{"waiting": map[string]any{}}},
			LastContact: now.Add(-time.Hour),
			KeysHeld:    []string{"{A}"},
			Waits:       []inventory.Wait{{Update: "U", Kind: "security", FirstSeen: now.Add(-3 * 24 * time.Hour)}},
		}
	}
	set := Defaults()
	set.Admins = []string{"Administrator", `ACME\Domain Admins`}
	got := Evaluate(set, good(), Table, now)
	if len(got) != len(Checks) {
		t.Fatalf("%d results", len(got))
	}
	for _, r := range got {
		if r.Status != OK {
			t.Errorf("%s: %+v", r.Check, r)
		}
	}
	type change func(*Facts, *Settings)
	for _, c := range []struct {
		check, status, reason, args string
		change                      change
	}{
		{BitLocker, Fail, "off", "C:", func(f *Facts, _ *Settings) {
			f.Inventory["bitlocker"].(map[string]any)["C:"].(map[string]any)["protection"] = "off"
		}},
		{BitLocker, Fail, "nokey", "C:", func(f *Facts, _ *Settings) { f.KeysHeld = nil }},
		{BitLocker, Unknown, "nodrive", "", func(f *Facts, _ *Settings) { f.Inventory["bitlocker"] = map[string]any{} }},
		{BitLocker, OK, "", "C:", func(f *Facts, _ *Settings) { // WMI gives either case: held in upper
			f.Inventory["bitlocker"].(map[string]any)["C:"].(map[string]any)["protectors"] = map[string]any{"{a}": "recovery password"}
			f.KeysHeld = []string{"{A}"}
		}},
		{Firewall, Fail, "off", "Private, Public", func(f *Facts, _ *Settings) {
			f.Inventory["security"].(map[string]any)["firewall"] = map[string]any{"Domain": true, "Private": false, "Public": false}
		}},
		{Antivirus, Fail, "old", "5", func(f *Facts, _ *Settings) {
			f.Now["defender"] = map[string]any{"signature_age_days": 5.0}
		}},
		{Antivirus, Fail, "defender_off", "", func(f *Facts, _ *Settings) {
			f.Inventory["defender"].(map[string]any)["realtime"] = false
		}},
		{Antivirus, OK, "other", "Sophos", func(f *Facts, _ *Settings) {
			f.Inventory["defender"] = map[string]any{"mode": "Passive Mode", "antivirus": map[string]any{
				"Windows Defender": map[string]any{"on": false, "up_to_date": true}, "Sophos": map[string]any{"on": true, "up_to_date": true}}}
		}},
		{Antivirus, Fail, "other_off", "Sophos", func(f *Facts, _ *Settings) {
			f.Inventory["defender"] = map[string]any{"mode": "Passive Mode", "antivirus": map[string]any{"Sophos": map[string]any{"on": true, "up_to_date": false}}}
		}},
		{Antivirus, OK, "other", "Bitdefender Antivirus", func(f *Facts, _ *Settings) {
			f.Inventory["defender"] = map[string]any{"mode": "Passive Mode", "antivirus": map[string]any{
				"Bitdefender Antivirus": map[string]any{"on": true, "up_to_date": true}}}
		}},
		{Antivirus, OK, "defender", "", func(f *Facts, _ *Settings) { // an older platform: no mode
			f.Inventory["defender"] = map[string]any{"mode": "", "realtime": true}
		}},
		{Antivirus, Unknown, "notread", "", func(f *Facts, _ *Settings) {
			f.Inventory["defender"] = map[string]any{"mode": "Passive Mode"} // a payload before v1.2
		}},
		{Updates, Fail, "waiting", "1 2026-11-17", func(f *Facts, _ *Settings) {
			f.Waits = []inventory.Wait{{Update: "U", Kind: "security", FirstSeen: now.Add(-20 * 24 * time.Hour)},
				{Update: "D", Kind: "driver", FirstSeen: now.Add(-90 * 24 * time.Hour)}}
		}},
		{Updates, Unknown, "notread", "", func(f *Facts, _ *Settings) { f.Now["updates"] = map[string]any{"waiting_error": "x"} }},
		{SecureBoot, Fail, "unsupported", "", func(f *Facts, _ *Settings) {
			f.Inventory["security"].(map[string]any)["secure_boot"] = "unsupported"
		}},
		{TPM, Fail, "none", "", func(f *Facts, _ *Settings) { f.Inventory["security"].(map[string]any)["tpm_present"] = false }},
		{Windows, Fail, "ended", "Windows 11 24H2 2026-10-13", func(f *Facts, _ *Settings) {
			f.Inventory["system"] = map[string]any{"build": "26100.7171", "edition": "Professional"}
		}},
		{Windows, OK, "until", "Windows 11 24H2 2027-10-12", func(f *Facts, _ *Settings) {
			f.Inventory["system"] = map[string]any{"build": "26100.7171", "edition": "Enterprise"}
		}},
		{Windows, OK, "until", "Windows 11 24H2 2029-10-09", func(f *Facts, _ *Settings) {
			f.Inventory["system"] = map[string]any{"build": "26100.7171", "edition": "EnterpriseS"}
		}},
		{Windows, Fail, "ended", "Windows 10 22H2 2025-10-14", func(f *Facts, _ *Settings) {
			f.Inventory["system"] = map[string]any{"build": "19045.6456", "edition": "Professional"}
		}},
		{Windows, OK, "until", "Windows 10 22H2 2028-10-10", func(f *Facts, s *Settings) {
			f.Inventory["system"] = map[string]any{"build": "19045.6456", "edition": "Professional"}
			s.Win10ESU = true
		}},
		{Windows, Fail, "ended", "Windows 10 21H2 2024-06-11", func(f *Facts, s *Settings) { // ESU: 22H2 only
			f.Inventory["system"] = map[string]any{"build": "19044.1", "edition": "Enterprise"}
			s.Win10ESU = true
		}},
		{Windows, Fail, "ended", "Windows 10 (19043) 2025-10-14", func(f *Facts, _ *Settings) {
			f.Inventory["system"] = map[string]any{"build": "19043.2364", "edition": "Professional"}
		}},
		{Windows, Unknown, "notintable", "27000.1 Professional", func(f *Facts, _ *Settings) {
			f.Inventory["system"] = map[string]any{"build": "27000.1", "edition": "Professional"}
		}},
		{Admins, Fail, "others", `OFFICE-01\anna`, func(f *Facts, _ *Settings) {
			f.Inventory["local_admins"] = []any{`OFFICE-01\Administrator`, `OFFICE-01\anna`}
		}},
		{Admins, Unknown, "notset", "", func(_ *Facts, s *Settings) { s.Admins = nil }},
		{Admins, OK, "", "", func(f *Facts, _ *Settings) { // a local account as WinNT names some, WORKGROUP\PC\name
			f.Inventory["local_admins"] = []any{`WORKGROUP\OFFICE-01\Administrator`, `ACME\Domain Admins`}
		}},
		{Admins, Fail, "others", `S-1-12-1-1-2-3-4`, func(f *Facts, _ *Settings) { // an Entra ID role, by its SID
			f.Inventory["local_admins"] = []any{`OFFICE-01\Administrator`, `S-1-12-1-1-2-3-4`}
		}},
		{Contact, Fail, "old", "2026-11-27", func(f *Facts, _ *Settings) { f.LastContact = now.Add(-10 * 24 * time.Hour) }},
	} {
		f, s := good(), set
		c.change(&f, &s)
		var r Result
		for _, x := range Evaluate(s, f, Table, now) {
			if x.Check == c.check {
				r = x
			}
		}
		if r.Status != c.status || r.Reason != c.reason || strings.Join(r.Args, " ") != c.args {
			t.Errorf("%s %s: %+v", c.check, c.reason, r)
		}
	}
	// No report yet: unknown, the contact still checked; a check off: none
	set.Checks = []string{TPM, Contact}
	got = Evaluate(set, Facts{LastContact: now}, Table, now)
	if len(got) != 2 || got[0].Status != Unknown || got[0].Reason != "noreport" || got[1].Status != OK {
		t.Fatalf("no report: %+v", got)
	}
}

func TestSettingsCheck(t *testing.T) {
	s := Defaults()
	s.Checks = []string{Contact, TPM, TPM}
	s.Admins = []string{" Administrator ", "administrator", "", `ACME\IT`}
	if err := s.Check(); err != nil || strings.Join(s.Checks, ",") != "tpm,contact" || strings.Join(s.Admins, ",") != `Administrator,ACME\IT` {
		t.Fatalf("%+v %v", s, err)
	}
	for _, bad := range []func(*Settings){
		func(s *Settings) { s.SignatureDays = 0 }, func(s *Settings) { s.UpdateDays = 91 }, func(s *Settings) { s.Checks = []string{"x"} },
		func(s *Settings) { s.Admins = []string{"a\nb"} },
	} {
		s := Defaults()
		bad(&s)
		if s.Check() == nil {
			t.Errorf("taken: %+v", s)
		}
	}
	if Table.Checked == "" || len(Table.Builds) == 0 {
		t.Fatal("the support table")
	}
}

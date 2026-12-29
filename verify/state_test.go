package verify_test

import (
	"errors"
	"maps"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/lechup/wmanager/internal/serveraddr"
	"github.com/lechup/wmanager/verify"
)

// The state's members of stage 4 (docs/state.md): names and paths as today's payload takes them, every member
// written out, the settings and the people checked.
func TestStateMembers(t *testing.T) {
	c := newCompany(t)
	h := strings.Repeat("ef", 32)
	office := strings.Repeat("cd", 32)
	good := map[string]func(*verify.State){
		"a group starting with _ or -": func(s *verify.State) { s.Default = []string{"_all", "-x"} },
		"a group's version": func(s *verify.State) {
			s.Version.Groups = map[string]verify.GroupVersion{"pilot": {Name: "v1.1.0", Files: map[string]string{"Provision.ps1": h}}}
		},
		"a password from a secret": func(s *verify.State) { s.Settings.ChocolateySources[0].PasswordSecret = "WifiOffice" },
		"no default browser":       func(s *verify.State) { s.Settings.DefaultBrowser = verify.DefaultBrowser{} },
		"an administrator account": func(s *verify.State) { s.Settings.AdminAccount = "Lukasz.admin" },
		"a RustDesk server":        func(s *verify.State) { s.Settings.RustDeskServer = "rustdesk.example.com" },
		"a RustDesk server's IPv4": func(s *verify.State) { s.Settings.RustDeskServer = "192.0.2.7" },
		"a RustDesk server's IPv6": func(s *verify.State) { s.Settings.RustDeskServer = "2001:db8::7" },
		"a source in a share":      func(s *verify.State) { s.Settings.ChocolateySources[0].URL = `\\nas\choco` },
		"a version with a suffix":  func(s *verify.State) { s.Version.Name = "v1.2.0-rc.1" },
		"a person": func(s *verify.State) {
			s.People = []verify.Person{{Name: "Ewa", Keys: []verify.Key{newKey(t, verify.ES256).ListKey()},
				Groups: []string{"office"}, Computers: []string{office}, Rights: []string{"jobs"}, Secrets: []string{"WifiOffice"}}}
		},
		"maintenance, the default": func(s *verify.State) { s.Maintenance = verify.DefaultMaintenance() },
		"the updates with drivers": func(s *verify.State) {
			s.Maintenance = verify.DefaultMaintenance()
			s.Maintenance.UpdateDrivers = true
		},
		"maintenance without restart": func(s *verify.State) {
			s.Maintenance = &verify.Maintenance{NoticeMinutes: 1, Windows: map[string]verify.Window{}}
		},
		"a window over midnight": func(s *verify.State) {
			s.Maintenance = verify.DefaultMaintenance()
			s.Maintenance.Windows["office"] = verify.Window{Days: []string{"Friday", "Saturday"}, Start: "22:00", End: "02:00"}
		},
		"the audit log kept 2 years":   func(s *verify.State) { s.AuditKeep = verify.MinAuditKeep },
		"the audit log kept 100 years": func(s *verify.State) { s.AuditKeep = verify.MaxAuditKeep },
	}
	for name, mod := range good {
		t.Run(name, func(t *testing.T) {
			s := state(t, c, 1)
			mod(&s)
			if _, err := verify.ParseState(marshal(t, s)); err != nil {
				t.Fatal(err)
			}
		})
	}
	bad := map[string]func(*verify.State){
		"a device's name":              func(s *verify.State) { s.Files = map[string]string{"groups/office/con.txt": h} },
		"a device's name in a folder":  func(s *verify.State) { s.Files = map[string]string{"groups/NUL/x.ps1": h} },
		"a segment ending in a dot":    func(s *verify.State) { s.Files = map[string]string{"groups/office./x.ps1": h} },
		"two paths, one file":          func(s *verify.State) { s.Files = map[string]string{"groups/Office/x.ps1": h, "groups/office/x.ps1": h} },
		"two version paths, one file":  func(s *verify.State) { s.Version.Files = map[string]string{"lib/A.ps1": h, "lib/a.ps1": h} },
		"a group twice, case aside":    func(s *verify.State) { s.Computers[0].Groups = []string{"office", "Office"} },
		"a group ending in a dot":      func(s *verify.State) { s.Default = []string{"office."} },
		"a group named as a device":    func(s *verify.State) { s.DefaultNew = []string{"aux"} },
		"a group's version, bad group": func(s *verify.State) { s.Version.Groups = map[string]verify.GroupVersion{"../x": {Name: "v1.0.0"}} },
		"a secret's name with a dash":  func(s *verify.State) { s.Secrets = map[string]string{"wifi-office": h} },
		"two secrets, one variable":    func(s *verify.State) { s.Secrets = map[string]string{"Wifi": h, "WIFI": h} },
		"no update day":                func(s *verify.State) { s.Settings.UpdateDays = []string{} },
		"a notice of 0 minutes":        func(s *verify.State) { s.Maintenance = verify.DefaultMaintenance(); s.Maintenance.NoticeMinutes = 0 },
		"a notice of 61 minutes":       func(s *verify.State) { s.Maintenance = verify.DefaultMaintenance(); s.Maintenance.NoticeMinutes = 61 },
		"a deadline of 15 days":        func(s *verify.State) { s.Maintenance = verify.DefaultMaintenance(); s.Maintenance.DeadlineDays = 15 },
		"the audit log kept 729 days":  func(s *verify.State) { s.AuditKeep = verify.MinAuditKeep - 1 },
		"the audit log kept too long":  func(s *verify.State) { s.AuditKeep = verify.MaxAuditKeep + 1 },
		"the audit log kept -1 days":   func(s *verify.State) { s.AuditKeep = -1 },
		"drivers without the updates": func(s *verify.State) {
			s.Maintenance = verify.DefaultMaintenance()
			s.Maintenance.InstallUpdates, s.Maintenance.UpdateDrivers = false, true
		},
		"a window without a day": func(s *verify.State) {
			s.Maintenance = verify.DefaultMaintenance()
			s.Maintenance.Windows["office"] = verify.Window{Days: []string{}, Start: "18:00", End: "22:00"}
		},
		"a window's days out of order": func(s *verify.State) {
			s.Maintenance = verify.DefaultMaintenance()
			s.Maintenance.Windows["office"] = verify.Window{Days: []string{"Friday", "Monday"}, Start: "18:00", End: "22:00"}
		},
		"a window ending as it starts": func(s *verify.State) {
			s.Maintenance = verify.DefaultMaintenance()
			s.Maintenance.Windows["office"] = verify.Window{Days: []string{"Friday"}, Start: "18:00", End: "18:00"}
		},
		"a window's time not HH:mm": func(s *verify.State) {
			s.Maintenance = verify.DefaultMaintenance()
			s.Maintenance.Windows["office"] = verify.Window{Days: []string{"Friday"}, Start: "6pm", End: "22:00"}
		},
		"a window of a bad group": func(s *verify.State) {
			s.Maintenance = verify.DefaultMaintenance()
			s.Maintenance.Windows["../x"] = verify.Window{Days: []string{"Friday"}, Start: "18:00", End: "22:00"}
		},
		"an install script's SHA-256 not hex": func(s *verify.State) {
			s.Settings.ChocolateyInstallSHA256 = strings.Repeat("g", 64)
		},
		"an install script's SHA-256 short": func(s *verify.State) {
			s.Settings.ChocolateyInstallSHA256 = strings.Repeat("a", 63)
		},
		"a day twice":                 func(s *verify.State) { s.Settings.UpdateDays = []string{"Monday", "Monday"} },
		"a day in Polish":             func(s *verify.State) { s.Settings.UpdateDays = []string{"poniedziałek"} },
		"an update at 24:00":          func(s *verify.State) { s.Settings.UpdateTime = "24:00" },
		"Chocolatey over http":        func(s *verify.State) { s.Settings.ChocolateyInstallURL = "http://example.com/install.ps1" },
		"a password's unknown secret": func(s *verify.State) { s.Settings.ChocolateySources[0].PasswordSecret = "Nope" },
		"a source twice": func(s *verify.State) {
			s.Settings.ChocolateySources = append(s.Settings.ChocolateySources, s.Settings.ChocolateySources[0])
		},
		"a process with a path":              func(s *verify.State) { s.Settings.RunningProcessMap = map[string][]string{"x": {`C:\x`}} },
		"an appx pattern with a space":       func(s *verify.State) { s.Settings.RemoveAppx = []string{"Microsoft Teams"} },
		"a browser without a ProgId":         func(s *verify.State) { s.Settings.DefaultBrowser.ProgID = "" },
		"an account with a slash":            func(s *verify.State) { s.Settings.AdminAccount = `PC\admin` },
		"an account with a space":            func(s *verify.State) { s.Settings.AdminAccount = "a b" },
		"an account ending in a dot":         func(s *verify.State) { s.Settings.AdminAccount = "admin." },
		"an account with a letter of Polish": func(s *verify.State) { s.Settings.AdminAccount = "Łukasz" },
		"a RustDesk server with a port":      func(s *verify.State) { s.Settings.RustDeskServer = "rd.example.com:21116" },
		"a RustDesk server's address":        func(s *verify.State) { s.Settings.RustDeskServer = "https://rd.example.com" },
		"a RustDesk server with a space":     func(s *verify.State) { s.Settings.RustDeskServer = "rd example.com" },
		"a RustDesk server with a zone":      func(s *verify.State) { s.Settings.RustDeskServer = "fe80::1%eth0" },
		"a RustDesk server of digits":        func(s *verify.State) { s.Settings.RustDeskServer = "10.1" },
		"a RustDesk server in hex":           func(s *verify.State) { s.Settings.RustDeskServer = "1.2.3.0xa" },
		"a RustDesk server on loopback":      func(s *verify.State) { s.Settings.RustDeskServer = "127.0.0.1" },
		"a RustDesk server unspecified":      func(s *verify.State) { s.Settings.RustDeskServer = "::" },
		"a browser's name with markup":       func(s *verify.State) { s.Settings.DefaultBrowser.Name = `x" /><Association Identifier=".pdf` },
		"a package's processes twice":        func(s *verify.State) { s.Settings.RunningProcessMap = map[string][]string{"vlc": {}, "VLC": {}} },
		"a source not an address":            func(s *verify.State) { s.Settings.ChocolateySources[0].URL = "ftp://x" },
		"a version not a tag":                func(s *verify.State) { s.Version.Name = "../x" },
		"a group's version not a tag": func(s *verify.State) {
			s.Version.Groups = map[string]verify.GroupVersion{"pilot": {Name: "latest", Files: map[string]string{}}}
		},
		"a file and a folder":         func(s *verify.State) { s.Files = map[string]string{"groups/office/a": h, "groups/office/A/x.ps1": h} },
		"logs kept 0 days":            func(s *verify.State) { s.Settings.LogRetentionDays = 0 },
		"a script for a day and more": func(s *verify.State) { s.Settings.ScriptTimeoutMinutes = 1441 },
		"a person without a right": func(s *verify.State) {
			s.People = []verify.Person{{Name: "Ewa", Keys: []verify.Key{newKey(t, verify.ES256).ListKey()}, Rights: []string{}}}
		},
		"a person with an unknown right": func(s *verify.State) {
			s.People = []verify.Person{{Name: "Ewa", Keys: []verify.Key{newKey(t, verify.ES256).ListKey()}, Rights: []string{"admin"}}}
		},
		"a person's computer not in the state": func(s *verify.State) {
			s.People = []verify.Person{{Name: "Ewa", Keys: []verify.Key{newKey(t, verify.ES256).ListKey()},
				Computers: []string{strings.Repeat("99", 32)}, Rights: []string{"jobs"}}}
		},
		"a person's secret not in the state": func(s *verify.State) {
			s.People = []verify.Person{{Name: "Ewa", Keys: []verify.Key{newKey(t, verify.ES256).ListKey()},
				Rights: []string{"jobs"}, Secrets: []string{"Nope"}}}
		},
		"one key, two people": func(s *verify.State) {
			k := newKey(t, verify.ES256).ListKey()
			s.People = []verify.Person{{Name: "Ewa", Keys: []verify.Key{k}, Rights: []string{"jobs"}},
				{Name: "Olek", Keys: []verify.Key{k}, Rights: []string{"jobs"}}}
		},
	}
	for name, mod := range bad {
		t.Run(name, func(t *testing.T) {
			s := state(t, c, 1)
			mod(&s)
			if _, err := verify.ParseState(marshal(t, s)); !errors.Is(err, verify.ErrStatement) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}

	// Every member written out, nested ones too: none left out, none null
	raw := string(marshal(t, state(t, c, 1)))
	for name, edit := range map[string][2]string{
		"a setting left out":              {`"privacy":true,`, ``},
		"a nested setting left out":       {`,"edge":true`, ``},
		"a setting null":                  {`"remove_appx":[`, `"remove_appx":null,"x":[`},
		"the groups' versions left out":   {`,"groups":{}`, ``},
		"default_new left out":            {`"default_new":[],`, ``},
		"people null":                     {`"people":[]`, `"people":null`},
		"maintenance null":                {`"actions":[]`, `"actions":[],"maintenance":null`},
		"maintenance's windows left out":  {`"actions":[]`, `"actions":[],"maintenance":{"restart":true,"notice_minutes":15,"deadline_days":3,"install_updates":true}`},
		"maintenance's false written out": {`"actions":[]`, `"actions":[],"maintenance":{"restart":true,"notice_minutes":15,"deadline_days":3,"install_updates":true,"update_drivers":false,"windows":{}}`},
		"an unknown member":               {`"actions":[]`, `"actions":[],"maintenance2":{}`},
		"audit_keep 0 written out":        {`"actions":[]`, `"actions":[],"audit_keep":0`},
		"audit_keep null":                 {`"actions":[]`, `"actions":[],"audit_keep":null`},
	} {
		t.Run(name, func(t *testing.T) {
			if !strings.Contains(raw, edit[0]) {
				t.Fatalf("%q not in %s", edit[0], raw)
			}
			if _, err := verify.ParseState([]byte(strings.Replace(raw, edit[0], edit[1], 1))); !errors.Is(err, verify.ErrStatement) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
	// Written otherwise but the same: other white space and member order, an escaped letter
	same := strings.Replace(strings.Replace(raw, `{"format":1,`, "{\n  \"format\": 1,\n", 1), `"OFFICE-03"`, `"OFFICE\u002d03"`, 1)
	if _, err := verify.ParseState([]byte(same)); err != nil {
		t.Fatalf("the same state written otherwise: %v", err)
	}

	// A person can't have an administrator's name (shown by it), regardless of case
	ch0, err := verify.VerifyChain(c.fingerprint(), c.lists)
	if err != nil {
		t.Fatal(err)
	}
	named := state(t, c, 1)
	named.People = []verify.Person{{Name: "ANNA", Keys: []verify.Key{newKey(t, verify.ES256).ListKey()}, Rights: []string{"jobs"}}}
	if _, err := ch0.VerifyState(sign(t, c.anna, marshal(t, named)), verify.Position{}); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("a person with an administrator's name: %v", err)
	}

	// A person can't hold an administrator's key
	ch, err := verify.VerifyChain(c.fingerprint(), c.lists)
	if err != nil {
		t.Fatal(err)
	}
	s := state(t, c, 1)
	s.People = []verify.Person{{Name: "Ewa", Keys: []verify.Key{c.anna.ListKey()}, Rights: []string{"jobs"}}}
	signed := sign(t, c.anna, marshal(t, s))
	if _, err := ch.VerifyState(signed, verify.Position{}); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("a person with an administrator's key, taken: %v", err)
	}
	if _, err := ch.CheckState(signed); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("a person with an administrator's key, checked again: %v", err)
	}
}

// A state's server is written as serveraddr.Normalize writes it, the one form the agents and wmanager-sign keep and
// compare as text: another spelling of one address (the default port written out, a trailing dot, IPv6 not in its
// short form) or a host that isn't a name is refused, and every address taken is Normalize's own.
func TestStateServer(t *testing.T) {
	c := newCompany(t)
	parse := func(server string) error {
		s := state(t, c, 1)
		s.Server = server
		_, err := verify.ParseState(marshal(t, s))
		return err
	}
	for _, good := range []string{"https://wm.example.com", "https://wm.example.com:8443", "https://192.0.2.7",
		"https://192.0.2.7:8443", "https://[::1]", "https://[2001:db8::7]:8443", "https://wm-1.example.com"} {
		if err := parse(good); err != nil {
			t.Errorf("%s refused: %v", good, err)
		}
	}
	for _, bad := range []string{"https://wm.example.com:443", "https://wm.example.com.", "https://[0:0:0:0:0:0:0:1]",
		"https://[2001:DB8::7]", "https://[::ffff:192.0.2.7]", "https://[::ffff:c000:207]", "https://[fe80::1%25eth0]",
		"https://wm_example.com",
		"https://-wm.example.com", "https://wm..example.com", "https://0x7f.1", "https://10.1", "https://192.0.2.07",
		"https://WM.example.com", "https://wm.example.com/", "https://user@wm.example.com", "https://wm.example.com:08443",
		"https://wm.example.com:0", "http://wm.example.com", "wm.example.com", " https://wm.example.com", ""} {
		if err := parse(bad); !errors.Is(err, verify.ErrStatement) {
			t.Errorf("%q taken: %v", bad, err)
		}
	}
	// Every address a state takes is Normalize's own, of hosts and ports spelled many ways
	for _, host := range []string{"wm.example.com", "WM.Example.COM", "wm.example.com.", "192.0.2.7", "192.0.2.07", "[::1]",
		"[0::1]", "[2001:DB8::7]", "[::ffff:192.0.2.7]", "[::ffff:c000:207]", "0x7f.1", "wm_x.com", "xn--bcher-kva.example"} {
		for _, port := range []string{"", ":443", ":8443", ":08443", ":0", ":65536"} {
			for _, end := range []string{"", "/", "?", "#"} {
				a := "https://" + host + port + end
				if parse(a) == nil {
					if n, err := serveraddr.Normalize(a); err != nil || n != a {
						t.Errorf("%s taken, Normalize gives %q, %v", a, n, err)
					}
				}
			}
		}
	}
}

// A computer's groups and version (decided 2026-11-29): a listed one gets the default groups then its own, an
// unlisted one default_new's only.
func TestViewOf(t *testing.T) {
	listed, other := strings.Repeat("cd", 32), strings.Repeat("99", 32)
	v := func(n string) verify.GroupVersion { return verify.GroupVersion{Name: n, Files: map[string]string{}} }
	s := verify.State{
		// ALL is a default group named again, pilot its own: pilot's version wins, as today
		// (Get-WmVersionGroupOrder), though all runs first
		Computers:  []verify.Computer{{ID: listed, Name: "OFFICE-03", Groups: []string{"ALL", "Office", "pilot"}}},
		Default:    []string{"all", "office"},
		DefaultNew: []string{"new"},
		Version: verify.Version{Name: "v1.0.0", Files: map[string]string{},
			Groups: map[string]verify.GroupVersion{"All": v("v1.0.1"), "PILOT": v("v1.1.0"), "new": v("v0.9.0")}},
	}
	got := s.ViewOf(listed)
	if !got.Listed || !slices.Equal(got.Groups, []string{"all", "office", "pilot"}) || got.Version.Name != "v1.1.0" {
		t.Fatalf("listed: %+v", got)
	}
	got = s.ViewOf(other)
	if got.Listed || !slices.Equal(got.Groups, []string{"new"}) || got.Version.Name != "v0.9.0" {
		t.Fatalf("not listed: %+v", got)
	}
	// Its own groups' versions come first, then the default groups', then the state's
	s.Computers[0].Groups = []string{"office"}
	if got := s.ViewOf(listed); got.Version.Name != "v1.0.1" {
		t.Fatalf("a default group's version: %+v", got)
	}
	s.Version.Groups = nil
	if got := s.ViewOf(listed); got.Version.Name != "v1.0.0" {
		t.Fatalf("the state's version: %+v", got)
	}
	s.DefaultNew = []string{}
	if got := s.ViewOf(other); got.Listed || len(got.Groups) != 0 {
		t.Fatalf("an empty default_new: %+v", got)
	}

	// Maintenance: none without it; the window of its own group first, then a default group's, then the company's
	// (the update's days, its time for two hours, over midnight too)
	if got := s.ViewOf(listed); got.Maintenance != nil {
		t.Fatalf("no maintenance: %+v", got.Maintenance)
	}
	s.Settings = verify.Settings{UpdateDays: []string{"Monday", "Thursday"}, UpdateTime: "23:30"}
	s.Maintenance = verify.DefaultMaintenance()
	got = s.ViewOf(listed)
	if m := got.Maintenance; m == nil || !m.Restart || m.NoticeMinutes != 15 || m.DeadlineDays != 3 || m.WindowOf != "" || !m.InstallUpdates || m.UpdateDrivers ||
		!slices.Equal(m.Window.Days, []string{"Monday", "Thursday"}) || m.Window.Start != "23:30" || m.Window.End != "01:30" {
		t.Fatalf("the company's window: %+v", got.Maintenance)
	}
	evening := verify.Window{Days: []string{"Friday"}, Start: "18:00", End: "22:00"}
	night := verify.Window{Days: []string{"Saturday"}, Start: "01:00", End: "05:00"}
	s.Maintenance.Windows = map[string]verify.Window{"ALL": evening}
	if got := s.ViewOf(listed); got.Maintenance.WindowOf != "ALL" || got.Maintenance.Window.Start != "18:00" {
		t.Fatalf("a default group's window: %+v", got.Maintenance)
	}
	s.Computers[0].Groups = []string{"office", "Pilot"}
	s.Maintenance.Windows["pilot"] = night
	if got := s.ViewOf(listed); got.Maintenance.WindowOf != "pilot" || got.Maintenance.Window.Start != "01:00" {
		t.Fatalf("its own group's window first: %+v", got.Maintenance)
	}
	s.Maintenance.InstallUpdates, s.Maintenance.UpdateDrivers, s.Maintenance.Restart = false, true, false
	if m := s.ViewOf(listed).Maintenance; m.InstallUpdates || !m.UpdateDrivers || m.Restart {
		t.Fatalf("each member its own: %+v", m)
	}
}

// A draft is checked as its state will be, before wmanager-sign sets the rest; a state's draft is where the next
// starts.
func TestStateDraft(t *testing.T) {
	c := newCompany(t)
	s := state(t, c, 1)
	d := verify.DraftOf(&s)
	if err := d.Check(); err != nil || !slices.Equal(d.Secrets, []string{"WifiOffice"}) || d.Release != s.Release {
		t.Fatalf("a state's draft: %+v, %v", d, err)
	}
	// Not named yet: the release and the version
	d.Release, d.Version.Name = "", ""
	if err := d.Check(); err != nil {
		t.Fatalf("a draft without its release yet: %v", err)
	}
	// Lists and maps left out are empty
	if err := (verify.StateDraft{Settings: verify.DefaultSettings()}).Check(); err != nil {
		t.Fatalf("an empty draft: %v", err)
	}
	for name, mod := range map[string]func(*verify.StateDraft){
		"no settings":          func(d *verify.StateDraft) { d.Settings = verify.Settings{} },
		"a secret twice":       func(d *verify.StateDraft) { d.Secrets = []string{"A", "A"} },
		"a bad path":           func(d *verify.StateDraft) { d.Files = map[string]string{"../x": strings.Repeat("ef", 32)} },
		"a release not a hash": func(d *verify.StateDraft) { d.Release = "x" },
	} {
		t.Run(name, func(t *testing.T) {
			d := verify.DraftOf(&s)
			mod(&d)
			if err := d.Check(); !errors.Is(err, verify.ErrStatement) {
				t.Fatalf("accepted: %v", err)
			}
		})
	}
}

// A computer gets its groups' files and, listed, the common list; nothing else.
func TestFilesOf(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	listed := strings.Repeat("cd", 32)
	s := verify.State{
		Computers: []verify.Computer{{ID: listed, Name: "OFFICE-03", Groups: []string{"office"}}},
		Default:   []string{"All"}, DefaultNew: []string{"new"},
		Files: map[string]string{"Choco-Reqs.txt": h("a"), "groups/office/x.ps1": h("b"), "Groups/ALL/y.ps1": h("c"),
			"groups/finance/z.ps1": h("d"), "groups/new/n.ps1": h("e"), "readme.txt": h("f"), "groups/officex/w.ps1": h("0")},
	}
	got := s.FilesOf(s.ViewOf(listed))
	want := map[string]string{"Choco-Reqs.txt": h("a"), "groups/office/x.ps1": h("b"), "Groups/ALL/y.ps1": h("c")}
	if !maps.Equal(got, want) {
		t.Fatalf("listed: %v", got)
	}
	if got := s.FilesOf(s.ViewOf(strings.Repeat("99", 32))); !maps.Equal(got, map[string]string{"groups/new/n.ps1": h("e")}) {
		t.Fatalf("not listed: %v", got)
	}
}

// The state's level 6: a Chocolatey mirror's install script's SHA-256 (decided 2026-12-29), in either case; left out
// when there is none, so a state without it is one an agent of level 5 takes, and written out empty refused (one
// spelling).
func TestInstallHashLevel(t *testing.T) {
	if verify.StateLevel != verify.InstallHashLevel || verify.InstallHashLevel != 6 {
		t.Fatal("the level")
	}
	c := newCompany(t)
	plain := state(t, c, 1)
	raw := string(marshal(t, plain))
	if strings.Contains(raw, "chocolatey_install_sha256") {
		t.Fatalf("a state without the SHA-256: %s", raw)
	}
	if p, err := verify.ParseState([]byte(raw)); err != nil || p.Settings.NeedsInstallHashLevel() {
		t.Fatalf("a state without the SHA-256: %v", err)
	}
	for _, h := range []string{strings.Repeat("ab", 32), strings.Repeat("AB", 32)} {
		s := state(t, c, 1)
		s.Settings.ChocolateyInstallURL = "https://mirror.example.com/install.ps1"
		s.Settings.ChocolateyInstallSHA256 = h
		p, err := verify.ParseState(marshal(t, s))
		if err != nil || !p.Settings.NeedsInstallHashLevel() || p.Settings.ChocolateyInstallSHA256 != h {
			t.Fatalf("%s: %v", h, err)
		}
	}
	empty := strings.Replace(raw, `"rustdesk_server":""`, `"rustdesk_server":"","chocolatey_install_sha256":""`, 1)
	if empty == raw {
		t.Fatal("no rustdesk_server to write it after")
	}
	if _, err := verify.ParseState([]byte(empty)); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("an empty SHA-256 written out: %v", err)
	}
}

// Each setting at fault is named, with the value at fault where there is one, for the panel to say which.
func TestSettingsErrors(t *testing.T) {
	cases := map[string]struct {
		edit  func(s *verify.Settings)
		value string
	}{
		"update_days":               {func(s *verify.Settings) { s.UpdateDays = []string{"Monday", "Monday"} }, "Monday"},
		"update_time":               {func(s *verify.Settings) { s.UpdateTime = "24:00" }, ""},
		"chocolatey_install_url":    {func(s *verify.Settings) { s.ChocolateyInstallURL = "http://x" }, ""},
		"chocolatey_install_sha256": {func(s *verify.Settings) { s.ChocolateyInstallSHA256 = "abc" }, ""},
		"chocolatey_sources":        {func(s *verify.Settings) { s.ChocolateySources = make([]verify.ChocolateySource, 21) }, ""},
		"source_name":               {func(s *verify.Settings) { s.ChocolateySources[0].Name = "a b" }, "a b"},
		"source_url":                {func(s *verify.Settings) { s.ChocolateySources[0].URL = "ftp://x" }, "chocolatey"},
		"source_priority":           {func(s *verify.Settings) { s.ChocolateySources[0].Priority = 1001 }, "chocolatey"},
		"source_user":               {func(s *verify.Settings) { s.ChocolateySources[0].User = " me" }, "chocolatey"},
		"source_password_secret":    {func(s *verify.Settings) { s.ChocolateySources[0].PasswordSecret = "Missing" }, "chocolatey"},
		"running_process_map":       {func(s *verify.Settings) { s.RunningProcessMap["vlc"] = []string{"a/b"} }, "vlc"},
		"remove_appx":               {func(s *verify.Settings) { s.RemoveAppx = append(s.RemoveAppx, "a b") }, "a b"},
		"default_browser":           {func(s *verify.Settings) { s.DefaultBrowser.Name = "A & B" }, ""},
		"admin_account":             {func(s *verify.Settings) { s.AdminAccount = "admin." }, ""},
		"log_retention_days":        {func(s *verify.Settings) { s.LogRetentionDays = 0 }, ""},
		"script_timeout_minutes":    {func(s *verify.Settings) { s.ScriptTimeoutMinutes = 1441 }, ""},
		"job_timeout_minutes":       {func(s *verify.Settings) { s.JobTimeoutMinutes = 0 }, ""},
	}
	if len(cases) != len(verify.SettingFields) {
		t.Fatalf("%d cases for %d fields", len(cases), len(verify.SettingFields))
	}
	if err := verify.CheckSettings(verify.DefaultSettings(), nil); err != nil {
		t.Fatal(err)
	}
	for _, f := range verify.SettingFields {
		c, ok := cases[f]
		if !ok {
			t.Errorf("no case for %s", f)
			continue
		}
		st := verify.DefaultSettings()
		c.edit(&st)
		var se *verify.SettingsError
		err := verify.CheckSettings(st, []string{"Present"})
		if !errors.As(err, &se) || se.Field != f || se.Value != c.value || !errors.Is(err, verify.ErrStatement) {
			t.Errorf("%s: %v (%+v)", f, err, se)
		}
	}
	// One way to write each value: no space at an end, the days in the week's order
	for _, c := range []struct {
		field, value string
		edit         func(s *verify.Settings)
	}{
		{"update_days", "Monday", func(s *verify.Settings) { s.UpdateDays = []string{"Friday", "Monday"} }},
		{"source_url", "chocolatey", func(s *verify.Settings) { s.ChocolateySources[0].URL = `C:\pkgs ` }},
		{"running_process_map", "vlc", func(s *verify.Settings) { s.RunningProcessMap["vlc"] = []string{"vlc "} }},
	} {
		st := verify.DefaultSettings()
		c.edit(&st)
		var se *verify.SettingsError
		if err := verify.CheckSettings(st, nil); !errors.As(err, &se) || se.Field != c.field || se.Value != c.value {
			t.Errorf("%s: %v", c.field, err)
		}
	}
	// A value at fault is cut between letters, not inside one
	st := verify.DefaultSettings()
	st.RemoveAppx = []string{strings.Repeat("a", 39) + "ż"}
	var se *verify.SettingsError
	if err := verify.CheckSettings(st, nil); !errors.As(err, &se) || !utf8.ValidString(se.Value) {
		t.Errorf("%v %q", err, se)
	}
	if msg := (&verify.SettingsError{Field: "log_retention_days"}).Error(); msg != "settings: log_retention_days" {
		t.Errorf("%q", msg)
	}
	st = verify.DefaultSettings()
	st.ChocolateySources[0].PasswordSecret = "Present"
	if err := verify.CheckSettings(st, []string{"Present"}); err != nil {
		t.Fatalf("a secret of the state: %v", err)
	}
}

// A draft carries the maintenance (its windows filled when none), checked as the state's.
func TestDraftMaintenance(t *testing.T) {
	c := newCompany(t)
	s := state(t, c, 1)
	s.Maintenance = &verify.Maintenance{Restart: true, NoticeMinutes: 15, DeadlineDays: 3}
	d := verify.DraftOf(&s)
	if d.Maintenance == nil || d.Filled().Maintenance.Windows == nil {
		t.Fatalf("%+v", d.Maintenance)
	}
	if err := d.Check(); err != nil {
		t.Fatal(err)
	}
	d.Maintenance.NoticeMinutes = 0
	if err := d.Check(); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("a notice of 0: %v", err)
	}
	s.Maintenance = nil
	if d := verify.DraftOf(&s); d.Maintenance != nil || d.Check() != nil {
		t.Fatal("none")
	}
}

// A draft carries the audit log's period, checked as the state's (v1.3, requirement 26b).
func TestDraftAuditKeep(t *testing.T) {
	c := newCompany(t)
	s := state(t, c, 1)
	s.AuditKeep = 1000
	d := verify.DraftOf(&s)
	if d.AuditKeep != 1000 || d.Check() != nil {
		t.Fatalf("%+v %v", d.AuditKeep, d.Check())
	}
	d.AuditKeep = 365
	if err := d.Check(); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("a period of 365 days: %v", err)
	}
}

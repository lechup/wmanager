package statements

import (
	"errors"
	"maps"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/lechup/wmanager/verify"
)

func TestGroupEdits(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	pc := strings.Repeat("cd", 32)
	d := verify.StateDraft{
		Computers: []verify.Computer{{ID: pc, Name: "OFFICE-03", Groups: []string{"Office", "all"}}},
		Default:   []string{"all"}, DefaultNew: []string{},
		Files: map[string]string{CommonList: h("a"), "groups/office/choco-reqs.txt": h("b"),
			"groups/office/scripts/10-x.ps1": h("c"), "groups/all/jobs/daily/y.ps1": h("d")},
		Version: verify.Version{Name: "v1.0.0", Files: map[string]string{},
			Groups: map[string]verify.GroupVersion{"OFFICE": {Name: "v1.1.0", Files: map[string]string{}}}},
		Settings: verify.DefaultSettings(),
	}.Filled()

	// One group by name regardless of case, with its files, list and computers
	gs := Groups(d)
	if len(gs) != 2 || gs[0].Name != "all" || !gs[0].Default || gs[0].List != "" || gs[0].Files != 1 ||
		gs[1].Name != "Office" || gs[1].Files != 2 || gs[1].List != "groups/office/choco-reqs.txt" || gs[1].Computers != 1 {
		t.Fatalf("the groups: %+v", gs)
	}
	if err := d.Check(); err != nil {
		t.Fatal(err)
	}

	// Made: its list; not twice, regardless of case; not with a bad name
	if err := AddGroup(&d, "finance", h("e")); err != nil || d.Files["groups/finance/choco-reqs.txt"] != h("e") {
		t.Fatalf("a new group: %v", err)
	}
	for name, want := range map[string]error{"FINANCE": ErrGroupTaken, "con": verify.ErrStatement, "a/b": verify.ErrStatement} {
		if err := AddGroup(&d, name, h("e")); !errors.Is(err, want) {
			t.Errorf("a new group %q: %v", name, err)
		}
	}

	// Renamed everywhere: files, computers, defaults, version; not onto another group
	if err := RenameGroup(&d, "office", "all"); !errors.Is(err, ErrGroupTaken) {
		t.Fatalf("renamed onto another: %v", err)
	}
	if err := RenameGroup(&d, "OFFICE", "sales"); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(d.Computers[0].Groups, []string{"sales", "all"}) || d.Files["groups/sales/scripts/10-x.ps1"] != h("c") ||
		d.Files["groups/sales/choco-reqs.txt"] != h("b") || d.Files["groups/office/choco-reqs.txt"] != "" ||
		d.Version.Groups["sales"].Name != "v1.1.0" || len(d.Version.Groups) != 1 {
		t.Fatalf("renamed: %+v", d)
	}
	// Only the case
	if err := RenameGroup(&d, "sales", "Sales"); err != nil || d.Computers[0].Groups[0] != "Sales" || d.Version.Groups["Sales"].Name != "v1.1.0" {
		t.Fatalf("renamed in case: %v %+v", err, d)
	}
	if err := RenameGroup(&d, "nope", "x"); !errors.Is(err, ErrNoGroup) {
		t.Fatalf("an unknown group renamed: %v", err)
	}
	if err := d.Check(); err != nil {
		t.Fatal(err)
	}

	// The default groups: only groups the draft names
	if err := SetDefaults(&d, []string{"all"}, []string{"finance"}); err != nil || !slices.Equal(d.DefaultNew, []string{"finance"}) {
		t.Fatalf("the defaults: %v", err)
	}
	if err := SetDefaults(&d, []string{"nope"}, nil); !errors.Is(err, ErrNoGroup) {
		t.Fatalf("an unknown default group: %v", err)
	}

	// A computer listed, its groups changed, taken off
	other := strings.Repeat("ef", 32)
	if err := SetComputer(&d, other, "OFFICE-07", true, []string{"finance"}); err != nil || len(d.Computers) != 2 ||
		d.Computers[1].Name != "OFFICE-07" {
		t.Fatalf("a computer added: %v %+v", err, d.Computers)
	}
	if err := SetComputer(&d, other, "", true, []string{"nope"}); !errors.Is(err, ErrNoGroup) {
		t.Fatalf("an unknown group given: %v", err)
	}
	if err := SetComputer(&d, pc, "", true, []string{}); err != nil || len(d.Computers[0].Groups) != 0 || d.Computers[0].Name != "OFFICE-03" {
		t.Fatalf("groups changed: %v %+v", err, d.Computers)
	}
	if err := SetComputer(&d, other, "", false, nil); err != nil || len(d.Computers) != 1 {
		t.Fatalf("taken off: %v %+v", err, d.Computers)
	}

	// A list set keeps its path's case; the common list
	if err := SetList(&d, "SALES", h("f")); err != nil || d.Files["groups/Sales/choco-reqs.txt"] != h("f") {
		t.Fatalf("a list set: %v %v", err, slices.Sorted(maps.Keys(d.Files)))
	}
	if err := SetList(&d, "", h("0")); err != nil || d.Files[CommonList] != h("0") {
		t.Fatalf("the common list set: %v", err)
	}
	if p, ok := ListOf(d, "all"); ok || p != "" {
		t.Fatalf("all has no list: %q", p)
	}
	if err := SetList(&d, "all", h("1")); err != nil || d.Files["groups/all/choco-reqs.txt"] != h("1") {
		t.Fatalf("a first list: %v", err)
	}

	// Paths in another case are the same group's and list, as the payload and NTFS take them
	e := verify.StateDraft{Files: map[string]string{"Groups/Office/x.ps1": h("a"), "Choco-Reqs.txt": h("b")}}
	if gs := Groups(e); len(gs) != 1 || gs[0].Name != "Office" || gs[0].Files != 1 {
		t.Fatalf("a path's case: %+v", gs)
	}
	if p, ok := ListOf(e, ""); !ok || p != "Choco-Reqs.txt" {
		t.Fatalf("the common list in another case: %q %v", p, ok)
	}
	if err := SetList(&e, "", h("c")); err != nil || e.Files["Choco-Reqs.txt"] != h("c") || len(e.Files) != 2 {
		t.Fatalf("the common list set in its case: %v %v", err, e.Files)
	}
	if err := RemoveGroup(&e, "office"); err != nil || len(e.Files) != 1 {
		t.Fatalf("a group's files in another case removed: %v %v", err, e.Files)
	}

	// Removed: its files and name everywhere
	if err := RemoveGroup(&d, "SALES"); err != nil {
		t.Fatal(err)
	}
	for p := range d.Files {
		if strings.HasPrefix(strings.ToLower(p), "groups/sales/") {
			t.Fatalf("a file of the removed group: %s", p)
		}
	}
	if len(d.Version.Groups) != 0 || slices.Contains(d.Computers[0].Groups, "Sales") {
		t.Fatalf("removed: %+v", d)
	}
	if err := d.Check(); err != nil {
		t.Fatal(err)
	}
}

func TestScriptEdits(t *testing.T) {
	h := func(c string) string { return strings.Repeat(c, 64) }
	d := verify.StateDraft{Files: map[string]string{
		"groups/Office/Scripts/10-a.PS1": h("a"), "groups/office/jobs/daily/b.ps1": h("b"), "groups/office/jobs/daily/x/c.ps1": h("c"),
		"groups/office/tools/setup.exe": h("d"), "groups/office/choco-reqs.txt": h("e"), "groups/other/scripts/o.ps1": h("f"),
		"choco-reqs.txt": h("0")}}.Filled()
	files := GroupFiles(d, "OFFICE")
	var run, other []string
	for _, f := range files {
		if f.Folder != "" {
			run = append(run, f.Folder+":"+f.Name)
		} else {
			other = append(other, f.Name)
		}
	}
	// .ps1 directly in a folder that runs, regardless of case; a nested one isn't run, as the payload finds them
	if !slices.Equal(run, []string{"scripts:10-a.PS1", "jobs/daily:b.ps1"}) || !slices.Equal(other, []string{"choco-reqs.txt", "c.ps1", "setup.exe"}) {
		t.Fatalf("the group's files: %v / %v", run, other)
	}
	for p, want := range map[string]string{"groups/Office/Scripts/10-a.PS1": "scripts", "groups/office/jobs/daily/x/c.ps1": "",
		"groups/office/tools/setup.exe": "", "choco-reqs.txt": "", "groups/office/events/e.ps1": "events"} {
		if got := FolderOf(p); got != want {
			t.Errorf("FolderOf(%s): %q, want %q", p, got, want)
		}
	}
	if p, err := ScriptPath(d, "OFFICE", "logon", "drive.ps1"); err != nil || p != "groups/Office/logon/drive.ps1" {
		t.Fatalf("a new script's path: %q %v", p, err)
	}
	if _, err := ScriptPath(d, "office", "jobs/monthly", "x.ps1"); !errors.Is(err, ErrNoFolder) {
		t.Fatalf("a folder that doesn't run: %v", err)
	}
	// Set and removed within its group only; a file there regardless of case
	if err := SetFile(&d, "office", "groups/other/scripts/o.ps1", h("1"), false); !errors.Is(err, ErrNotInState) {
		t.Fatalf("another group's file set: %v", err)
	}
	if err := SetFile(&d, "office", "groups/office/jobs/daily/B.ps1", h("1"), true); !errors.Is(err, ErrFileThere) {
		t.Fatalf("a file twice: %v", err)
	}
	if err := SetFile(&d, "office", "groups/office/jobs/daily/B.ps1", h("1"), false); err != nil || d.Files["groups/office/jobs/daily/b.ps1"] != h("1") {
		t.Fatalf("a file set in its case: %v", err)
	}
	if err := RemoveFile(&d, "office", "choco-reqs.txt"); !errors.Is(err, ErrNotInState) {
		t.Fatalf("the common list removed as the group's: %v", err)
	}
	if err := RemoveFile(&d, "other", "groups/other/scripts/o.ps1"); !errors.Is(err, ErrLastFile) || d.Files["groups/other/scripts/o.ps1"] == "" {
		t.Fatalf("a group's last file removed: %v", err)
	}
	if err := RemoveFile(&d, "office", "groups/office/tools/setup.exe"); err != nil || d.Files["groups/office/tools/setup.exe"] != "" {
		t.Fatalf("a file removed: %v", err)
	}
}

// A library item's copy goes where tools/groups.ps1 enable puts one.
func TestLibraryPath(t *testing.T) {
	h := strings.Repeat("a", 64)
	d := verify.StateDraft{Files: map[string]string{"groups/Office/scripts/10-x.ps1": h, "groups/office/scripts/25-y.ps1": h,
		"groups/office/logon/notes.ps1": h}}.Filled()
	for _, c := range []struct{ kind, every, name, folder, want string }{
		{"script", "", "power", "scripts", "groups/Office/scripts/30-power.ps1"},
		{"logon", "", "network-drive", "logon", "groups/Office/logon/10-network-drive.ps1"},
		{"job", "", "system-report", "jobs/daily", "groups/Office/jobs/daily/system-report.ps1"},
		{"job", "weekly", "system-report", "jobs/daily", "groups/Office/jobs/weekly/system-report.ps1"},
		{"event", "", "on-network", "events", "groups/Office/events/on-network.ps1"},
	} {
		if got, err := LibraryPath(d, "office", c.kind, c.every, c.name, c.folder); err != nil || got != c.want {
			t.Errorf("%s: %q %v, want %q", c.name, got, err, c.want)
		}
	}
	if _, err := LibraryPath(d, "office", "job", "monthly", "x", "jobs/daily"); !errors.Is(err, ErrNoFolder) {
		t.Fatalf("a schedule that isn't one: %v", err)
	}
	d.Files["groups/office/scripts/95-z.ps1"] = h
	if _, err := LibraryPath(d, "office", "script", "", "power", "scripts"); !errors.Is(err, ErrNoRoom) {
		t.Fatalf("no number left: %v", err)
	}
}

func TestSecretEdits(t *testing.T) {
	d := verify.StateDraft{Settings: verify.DefaultSettings(), Secrets: []string{"Wifi"}}.Filled()
	if err := AddSecret(&d, "Token"); err != nil || !reflect.DeepEqual(d.Secrets, []string{"Token", "Wifi"}) {
		t.Fatalf("%v %v", err, d.Secrets)
	}
	if err := AddSecret(&d, "WIFI"); !errors.Is(err, ErrSecretTaken) {
		t.Fatalf("a name twice regardless of case: %v", err)
	}
	if AddSecret(&d, "1x") == nil || AddSecret(&d, "a-b") == nil || AddSecret(&d, strings.Repeat("a", 65)) == nil {
		t.Fatal("a bad name added")
	}
	d.Settings.ChocolateySources[0].PasswordSecret = "Token"
	var inUse *SecretInUse
	if err := RemoveSecret(&d, "token"); !errors.As(err, &inUse) || inUse.Source != "chocolatey" {
		t.Fatalf("a source's password removed: %v", err)
	}
	if err := d.Check(); err != nil {
		t.Fatal(err)
	}
	if err := RemoveSecret(&d, "wifi"); err != nil || !reflect.DeepEqual(d.Secrets, []string{"Token"}) {
		t.Fatalf("%v %v", err, d.Secrets)
	}
	if err := RemoveSecret(&d, "wifi"); !errors.Is(err, ErrNoSecret) {
		t.Fatalf("removed twice: %v", err)
	}
}

func TestVersionEdits(t *testing.T) {
	d := verify.StateDraft{Settings: verify.DefaultSettings(), Version: verify.Version{Name: "v1.0.0", Files: map[string]string{"Provision.ps1": strings.Repeat("a", 64)}},
		Files: map[string]string{"groups/Pilot/choco-reqs.txt": strings.Repeat("b", 64)}}.Filled()
	if err := SetRelease(&d, strings.Repeat("AB", 32)); err != nil || d.Release != strings.Repeat("ab", 32) {
		t.Fatalf("%v %q", err, d.Release)
	}
	if SetRelease(&d, "ab") == nil || SetRelease(&d, strings.Repeat("zz", 32)) == nil {
		t.Fatal("a release that isn't a SHA-256")
	}
	// The same version keeps its files; another has none until stage 6
	if err := SetVersion(&d, "v1.0.0"); err != nil || len(d.Version.Files) != 1 {
		t.Fatalf("the same version: %v %v", err, d.Version.Files)
	}
	if err := SetVersion(&d, "v1.1.0"); err != nil || d.Version.Name != "v1.1.0" || len(d.Version.Files) != 0 {
		t.Fatalf("another version: %v %+v", err, d.Version)
	}
	if SetVersion(&d, "1.1") == nil {
		t.Fatal("a version that isn't a tag")
	}
	// A group's own: the draft's spelling kept, one per group regardless of case, a new group named for it
	if err := SetGroupVersion(&d, "pilot", "v1.2.0"); err != nil {
		t.Fatal(err)
	}
	if err := SetGroupVersion(&d, "PILOT", "v1.2.1"); err != nil {
		t.Fatal(err)
	}
	if err := SetGroupVersion(&d, "lab", "v1.3.0"); err != nil {
		t.Fatal(err)
	}
	want := map[string]verify.GroupVersion{"Pilot": {Name: "v1.2.1", Files: map[string]string{}}, "lab": {Name: "v1.3.0", Files: map[string]string{}}}
	if !reflect.DeepEqual(d.Version.Groups, want) {
		t.Fatalf("%+v", d.Version.Groups)
	}
	if !hasGroup(&d, "LAB") {
		t.Fatal("a group named only for its version isn't a group")
	}
	if SetGroupVersion(&d, "a b", "v1.0.0") == nil || SetGroupVersion(&d, "lab", "latest") == nil {
		t.Fatal("a bad group or version")
	}
	if err := RemoveGroupVersion(&d, "LAB"); err != nil || len(d.Version.Groups) != 1 {
		t.Fatalf("%v %+v", err, d.Version.Groups)
	}
	if err := RemoveGroupVersion(&d, "lab"); !errors.Is(err, ErrNoVersion) {
		t.Fatalf("removed twice: %v", err)
	}
	if err := d.Check(); err != nil {
		t.Fatal(err)
	}
}

func TestPeopleEdits(t *testing.T) {
	d := verify.StateDraft{Settings: verify.DefaultSettings()}.Filled()
	bob := verify.Person{Name: "Bob", Rights: []string{"jobs"}}
	if err := SetPerson(&d, "", bob); err != nil {
		t.Fatal(err)
	}
	if err := SetPerson(&d, "", verify.Person{Name: "BOB", Rights: []string{"jobs"}}); !errors.Is(err, ErrPersonTaken) {
		t.Fatalf("a name twice regardless of case: %v", err)
	}
	if err := SetPerson(&d, "", verify.Person{Name: " Ann", Rights: []string{"jobs"}}); err == nil {
		t.Fatal("a name with a space around it")
	}
	if err := SetPerson(&d, "", verify.Person{Name: "ann", Rights: []string{"jobs"}}); err != nil {
		t.Fatal(err)
	}
	// Renamed and changed in place, sorted by name; the empty lists written as empty
	if err := SetPerson(&d, "Bob", verify.Person{Name: "Robert", Rights: []string{"jobs"}, Groups: []string{"office"}}); err != nil {
		t.Fatal(err)
	}
	if len(d.People) != 2 || d.People[0].Name != "ann" || d.People[1].Name != "Robert" || d.People[1].Groups[0] != "office" ||
		d.People[0].Computers == nil || d.People[0].Keys == nil || d.People[0].Secrets == nil {
		t.Fatalf("%+v", d.People)
	}
	if err := SetPerson(&d, "Bob", bob); !errors.Is(err, ErrNoPerson) {
		t.Fatalf("one no longer there: %v", err)
	}
	if err := SetPerson(&d, "Robert", verify.Person{Name: "ANN", Rights: []string{"jobs"}}); !errors.Is(err, ErrPersonTaken) {
		t.Fatalf("renamed onto another: %v", err)
	}
	// A computer unlisted and a secret removed narrow the people who named them
	d.Computers = []verify.Computer{{ID: strings.Repeat("c", 64), Name: "PC", Groups: []string{}}}
	d.Secrets = []string{"Wifi"}
	d.People[0].Computers, d.People[0].Secrets = []string{strings.Repeat("c", 64)}, []string{"Wifi"}
	if err := SetComputer(&d, strings.Repeat("c", 64), "PC", false, nil); err != nil || len(d.People[0].Computers) != 0 {
		t.Fatalf("unlisted: %v %+v", err, d.People[0])
	}
	if err := RemoveSecret(&d, "WIFI"); err != nil || len(d.People[0].Secrets) != 0 {
		t.Fatalf("a secret removed: %v %+v", err, d.People[0])
	}
	if err := RemovePerson(&d, "ann"); err != nil || len(d.People) != 1 {
		t.Fatalf("%v %+v", err, d.People)
	}
	if err := RemovePerson(&d, "ann"); !errors.Is(err, ErrNoPerson) {
		t.Fatalf("removed twice: %v", err)
	}
}

// The actions approved in advance follow their groups: renamed with them; a group removed taken out of them, and an
// action left without one removed with its script.
func TestActionsFollowGroups(t *testing.T) {
	lo, hi := int64(0), int64(60)
	restart := verify.Action{Name: "restart", Script: "actions/restart.ps1", Groups: []string{"office", "finance"}, RunAs: "system",
		Params: []verify.ActionParam{{Name: "delay", Min: &lo, Max: &hi}}, PerHour: 2, Limit: 120}
	scan := verify.Action{Name: "defender-scan", Script: "actions/defender-scan.ps1", Groups: []string{"office"}, RunAs: "system",
		Params: []verify.ActionParam{}, PerHour: 1, Limit: 600}
	d := verify.StateDraft{Computers: []verify.Computer{{ID: strings.Repeat("a", 64), Name: "PC-1", Groups: []string{"office", "finance"}}},
		Files: map[string]string{}}
	for _, a := range []verify.Action{restart, scan} {
		if err := SetAction(&d, a, strings.Repeat("b", 64)); err != nil {
			t.Fatal(err)
		}
	}
	if err := SetAction(&d, verify.Action{Name: "update-now", Script: "actions/update-now.ps1", Groups: []string{"nowhere"},
		RunAs: "system", Params: []verify.ActionParam{}, PerHour: 1, Limit: 60}, strings.Repeat("c", 64)); !errors.Is(err, ErrNoGroup) {
		t.Fatalf("an action of a group the draft hasn't: %v", err)
	}
	if err := RenameGroup(&d, "office", "Front"); err != nil || d.Actions[0].Groups[0] != "Front" || d.Actions[1].Groups[0] != "Front" {
		t.Fatalf("renamed: %v %+v", err, d.Actions)
	}
	if err := RemoveGroup(&d, "Front"); err != nil {
		t.Fatal(err)
	}
	if len(d.Actions) != 1 || d.Actions[0].Name != "restart" || strings.Join(d.Actions[0].Groups, ",") != "finance" ||
		d.Files["actions/defender-scan.ps1"] != "" || d.Files["actions/restart.ps1"] == "" {
		t.Fatalf("removed: %+v %v", d.Actions, d.Files)
	}
}

// A group's window: set and removed in a draft with maintenance only, of a group it names; carried by a rename,
// gone with the group.
func TestWindows(t *testing.T) {
	d := verify.StateDraft{Default: []string{"office"}}
	w := &verify.Window{Days: []string{"Friday"}, Start: "18:00", End: "22:00"}
	if err := SetWindow(&d, "office", w); !errors.Is(err, ErrNoMaintenance) {
		t.Fatalf("without maintenance: %v", err)
	}
	d.Maintenance = verify.DefaultMaintenance()
	if err := SetWindow(&d, "nope", w); !errors.Is(err, ErrNoGroup) {
		t.Fatalf("no such group: %v", err)
	}
	if err := SetWindow(&d, "Office", w); err != nil || d.Maintenance.Windows["Office"].Start != "18:00" {
		t.Fatalf("set: %v %+v", err, d.Maintenance)
	}
	if err := RenameGroup(&d, "office", "biuro"); err != nil || len(d.Maintenance.Windows) != 1 || d.Maintenance.Windows["biuro"].End != "22:00" {
		t.Fatalf("renamed: %v %+v", err, d.Maintenance.Windows)
	}
	if err := RemoveGroup(&d, "biuro"); err != nil || len(d.Maintenance.Windows) != 0 {
		t.Fatalf("removed with the group: %v %+v", err, d.Maintenance.Windows)
	}
	d.Maintenance.Windows["gone"] = *w // a group's left after it is gone: still removed
	if err := SetWindow(&d, "gone", nil); err != nil || len(d.Maintenance.Windows) != 0 {
		t.Fatalf("a gone group's: %v", err)
	}
	if err := SetWindow(&d, "gone", w); !errors.Is(err, ErrNoGroup) {
		t.Fatalf("set for a gone group: %v", err)
	}
	d.Default = []string{"office"}
	_ = SetWindow(&d, "office", w)
	if err := SetWindow(&d, "OFFICE", nil); err != nil || len(d.Maintenance.Windows) != 0 {
		t.Fatalf("removed: %v %+v", err, d.Maintenance.Windows)
	}
}

// The networks of the next state (v1.4, part 2d): put in by subnet then router, changed by id, taken out (none left:
// none written out, a state v1.3's agents take); a secret removed is no longer SNMP's there.
func TestNetworkEdits(t *testing.T) {
	d := verify.StateDraft{Settings: verify.DefaultSettings(), Secrets: []string{"SnmpPrinters"}}.Filled()
	office := verify.Network{ID: "3fba6824-e7fc-4543-a054-3f16f66d0167", Name: "Office", Site: "Kraków", Subnet: "192.168.10.0/24",
		GatewayMAC: "00:16:3e:77:00:01", Discovery: true, SNMP: []string{"SnmpPrinters"}}
	wifi := verify.Network{ID: "0c3cd4f1-6a43-4a43-9d0f-5f1b8b2f1a01", Site: "Kraków", Subnet: "10.0.0.0/24", GatewayMAC: "00:16:3e:77:00:02",
		SNMP: []string{}}
	if SetNetwork(&d, office) != nil || SetNetwork(&d, wifi) != nil || len(d.Networks) != 2 || d.Networks[0].ID != wifi.ID {
		t.Fatalf("%+v", d.Networks)
	}
	if err := d.Check(); err != nil {
		t.Fatal(err)
	}
	office.Monitoring = true
	if SetNetwork(&d, office) != nil || len(d.Networks) != 2 || !d.Networks[1].Monitoring {
		t.Fatalf("changed: %+v", d.Networks)
	}
	if err := RemoveSecret(&d, "snmpprinters"); err != nil || len(d.Networks[1].SNMP) != 0 || d.Check() != nil {
		t.Fatalf("a secret removed: %v %+v", err, d.Networks)
	}
	if RemoveNetwork(&d, wifi.ID) != nil || RemoveNetwork(&d, office.ID) != nil || d.Networks != nil {
		t.Fatalf("taken out: %+v", d.Networks)
	}
	if err := RemoveNetwork(&d, office.ID); !errors.Is(err, ErrNoNetwork) {
		t.Fatalf("one not there: %v", err)
	}
}

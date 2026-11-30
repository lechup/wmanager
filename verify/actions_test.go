package verify

import (
	"strings"
	"testing"
)

func n(v int64) *int64 { return &v }

// The actions a state may list, and the parameters a run of one is asked with.
func TestActions(t *testing.T) {
	restart := Action{Name: "restart", Script: "actions/restart.ps1", Groups: []string{"Office"}, RunAs: "system",
		Params: []ActionParam{{Name: "delay", Min: n(0), Max: n(240)}}, PerHour: 2, Limit: 120}
	scan := Action{Name: "defender-scan", Script: "actions/defender-scan.ps1", Groups: []string{"office"}, RunAs: "system",
		Params: []ActionParam{{Name: "type", Choices: []string{"quick", "full"}}}, PerHour: 2, Limit: 14400}
	files := map[string]string{"actions/restart.ps1": strings.Repeat("a", 64), "actions/defender-scan.ps1": strings.Repeat("b", 64),
		"groups/finance/x.ps1": strings.Repeat("c", 64)}
	good := State{Actions: []Action{restart, scan}, Files: files}
	if err := checkActions(&good); err != nil {
		t.Fatal(err)
	}
	bad := func(edit func(a *Action)) error {
		a := restart
		a.Params = append([]ActionParam(nil), restart.Params...)
		edit(&a)
		return checkActions(&State{Actions: []Action{a}, Files: files})
	}
	for name, edit := range map[string]func(a *Action){
		"a script not among the files": func(a *Action) { a.Script = "actions/other.ps1" },
		"no group":                     func(a *Action) { a.Groups = nil },
		"run as someone else":          func(a *Action) { a.RunAs = "admin" },
		"no runs an hour":              func(a *Action) { a.PerHour = 0 },
		"61 runs an hour":              func(a *Action) { a.PerHour = 61 },
		"a limit of a day and more":    func(a *Action) { a.Limit = 86401 },
		"a bad name":                   func(a *Action) { a.Name = "Restart Now" },
		"a number without its max":     func(a *Action) { a.Params[0].Max = nil },
		"bounds the wrong way":         func(a *Action) { a.Params[0].Min, a.Params[0].Max = n(5), n(1) },
		"a number and choices":         func(a *Action) { a.Params[0].Choices = []string{"x"} },
		"neither":                      func(a *Action) { a.Params[0].Min, a.Params[0].Max = nil, nil },
		"a choice of free text":        func(a *Action) { a.Params = []ActionParam{{Name: "m", Choices: []string{"hello world"}}} },
		"a parameter twice":            func(a *Action) { a.Params = append(a.Params, a.Params[0]) },
		"another group's file":         func(a *Action) { a.Script = "groups/finance/x.ps1" },
		"a choice like an option":      func(a *Action) { a.Params = []ActionParam{{Name: "m", Choices: []string{"-Force"}}} },
	} {
		if bad(edit) == nil {
			t.Errorf("%s: taken", name)
		}
	}
	if err := checkActions(&State{Actions: []Action{restart, restart}, Files: files}); err == nil {
		t.Error("an action twice: taken")
	}

	// Who may run it, and with what
	if !restart.MayRun([]string{"office", "finance"}) || restart.MayRun([]string{"finance"}) {
		t.Error("the groups that may run it")
	}
	for given, ok := range map[string]bool{"delay=0": true, "delay=240": true, "delay=241": false, "delay=-1": false,
		"delay=05": false, "delay= 5": false, "delay=abc": false, "": false, "delay=5&extra=1": false} {
		params := map[string]string{}
		for _, kv := range strings.Split(given, "&") {
			if k, v, found := strings.Cut(kv, "="); found {
				params[k] = v
			}
		}
		if err := restart.CheckParams(params); (err == nil) != ok {
			t.Errorf("restart %q: %v", given, err)
		}
	}
	if scan.CheckParams(map[string]string{"type": "full"}) != nil || scan.CheckParams(map[string]string{"type": "deep"}) == nil {
		t.Error("a choice")
	}

	// A computer gets the scripts of the actions its groups may run
	st := State{Actions: []Action{restart}, Files: files}
	if f := st.FilesOf(View{Groups: []string{"office"}}); f["actions/restart.ps1"] == "" || f["actions/defender-scan.ps1"] != "" {
		t.Errorf("the files of a computer of office: %v", f)
	}
	if f := st.FilesOf(View{Groups: []string{"finance"}}); f["actions/restart.ps1"] != "" {
		t.Errorf("the files of a computer of finance: %v", f)
	}
}

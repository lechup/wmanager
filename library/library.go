// Package library is wmanager's library of ready scripts and jobs (library/), built into the server and
// wmanager-sign of the release it comes with: the panel copies an item into a group, as the management source's group tool once did
// today, and wmanager-sign shows a group's copy as its changes from the item of its own release (its settings,
// mostly), not as a new file it would have to read whole.
//
// An item's first line names it and its revision, its second line says what it does:
//
//	# wmanager library: power, revision 1
//	# Power: when the screen turns off and the computer sleeps, ...
package library

import (
	"embed"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/lechup/wmanager/verify"
)

//go:embed scripts jobs logon actions once
var files embed.FS

// Item is an item of the library.
type Item struct {
	Name     string
	Revision int
	Summary  string
	Kind     string // script, job, logon, startup, event, action or once (a single job's script: not a group's)
	Every    string // a job's schedule as the library has it: hourly, daily or weekly
	Folder   string // the group's folder it goes in: scripts, jobs/<every>, logon, startup or events
	Path     string // in the library
	Text     []byte // as a group's copy is written (Copy)
}

// Kinds by the library's folder.
var places = []struct{ kind, every, dir string }{
	{"script", "", "scripts"}, {"job", "hourly", "jobs/hourly"}, {"job", "daily", "jobs/daily"},
	{"job", "weekly", "jobs/weekly"}, {"logon", "", "logon"}, {"startup", "", "startup"}, {"event", "", "events"},
	{"action", "", "actions"}, {"once", "", "once"},
}

// header is the first line, regardless of case as tools/groups.ps1 matches it
var header = regexp.MustCompile(`(?i)^# wmanager library: ([A-Za-z0-9._-]+), revision ([0-9]+)\s*$`)

// Header reads an item's first lines: its name, revision and summary;
// ok false for a file that isn't one (a group's script of its own, say).
func Header(text []byte) (name string, revision int, summary string, ok bool) {
	lines := regexp.MustCompile(`\r?\n`).Split(strings.TrimPrefix(string(text), "\ufeff"), 3)
	m := header.FindStringSubmatch(lines[0])
	if m == nil {
		return "", 0, "", false
	}
	revision, err := strconv.Atoi(m[2])
	if err != nil {
		return "", 0, "", false
	}
	if len(lines) > 1 {
		if s, ok := strings.CutPrefix(lines[1], "#"); ok {
			summary = strings.TrimSpace(s)
		}
	}
	return m[1], revision, summary, true
}

// Copy is a file's text as a group's copy is written, as Windows PowerShell 5.1 reads a script and as
// tools/groups.ps1 enable writes one: UTF-8 with a BOM, CRLF line ends, the last line ended too.
func Copy(text []byte) []byte {
	t := strings.TrimPrefix(string(text), "\ufeff")
	lines := regexp.MustCompile(`\r?\n`).Split(t, -1)
	out := strings.Join(lines, "\r\n")
	if !strings.HasSuffix(out, "\r\n") {
		out += "\r\n"
	}
	return append([]byte("\ufeff"), out...)
}

// Items are the library's items, by kind as tools/groups.ps1 lists them, then by file name.
func Items() []Item {
	var out []Item
	for _, p := range places {
		entries, err := fs.ReadDir(files, p.dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasSuffix(e.Name(), ".ps1") {
				continue
			}
			raw, err := files.ReadFile(path.Join(p.dir, e.Name()))
			if err != nil {
				continue
			}
			name, rev, summary, ok := Header(raw)
			if !ok {
				continue
			}
			out = append(out, Item{Name: name, Revision: rev, Summary: summary, Kind: p.kind, Every: p.every,
				Folder: p.dir, Path: "library/" + p.dir + "/" + e.Name(), Text: Copy(raw)})
		}
	}
	return out
}

// KindOf is the kind a group's script runs as by its folder, as the payload runs it (folders and .ps1 regardless of
// case, as Windows has them): script, job, logon, startup or event; "" for a file that doesn't run.
func KindOf(p string) string {
	parts := strings.Split(p, "/")
	if len(parts) < 4 || !strings.EqualFold(parts[0], "groups") || !strings.HasSuffix(strings.ToLower(p), ".ps1") {
		return ""
	}
	switch rest := parts[2:]; len(rest) {
	case 2:
		switch strings.ToLower(rest[0]) {
		case "scripts":
			return "script"
		case "logon", "startup":
			return strings.ToLower(rest[0])
		case "events":
			return "event"
		}
	case 3:
		if every := strings.ToLower(rest[1]); strings.EqualFold(rest[0], "jobs") && (every == "hourly" || every == "daily" || every == "weekly") {
			return "job"
		}
	}
	return ""
}

// Find is the item of a name (regardless of case), as this release has it.
func Find(name string) (Item, bool) {
	i := slices.IndexFunc(Items(), func(it Item) bool { return strings.EqualFold(it.Name, name) })
	if i < 0 {
		return Item{}, false
	}
	return Items()[i], true
}

// The lines of an action's header: its parameters ("# wmanager-action-param: delay 0 240" for a number within
// bounds, "# wmanager-action-param: type quick full" for one of a list), its runs an hour and its time limit in
// seconds; who it runs as is its "# wmanager-run-as:" line (system without one).
var (
	actionParam   = regexp.MustCompile(`(?im)^#\s*wmanager-action-param:\s*(\S+)\s+(.+?)\s*$`)
	actionPerHour = regexp.MustCompile(`(?im)^#\s*wmanager-action-per-hour:\s*([0-9]+)\s*$`)
	actionLimit   = regexp.MustCompile(`(?im)^#\s*wmanager-action-limit:\s*([0-9]+)\s*$`)
	runAsLine     = regexp.MustCompile(`(?im)^#\s*wmanager-run-as:\s*(\S+)\s*$`)
	wholeNumber   = regexp.MustCompile(`^-?[0-9]+$`)
)

// ActionOf is an action item as the state lists it before groups are given: its script at actions/<file>, who it
// runs as, its parameters with the bounds the item allows (the widest an administrator may give), its runs an hour
// and its time limit.
func ActionOf(it Item) (verify.Action, error) {
	if it.Kind != "action" {
		return verify.Action{}, fmt.Errorf("library: %s isn't an action", it.Name)
	}
	t := strings.ReplaceAll(string(it.Text), "\r\n", "\n")
	a := verify.Action{Name: it.Name, Script: "actions/" + path.Base(it.Path), Groups: []string{}, RunAs: "system",
		Params: []verify.ActionParam{}, PerHour: 1, Limit: 300}
	if m := runAsLine.FindStringSubmatch(t); m != nil {
		a.RunAs = strings.ToLower(m[1])
	}
	if m := actionPerHour.FindStringSubmatch(t); m != nil {
		a.PerHour, _ = strconv.Atoi(m[1])
	}
	if m := actionLimit.FindStringSubmatch(t); m != nil {
		a.Limit, _ = strconv.ParseInt(m[1], 10, 64)
	}
	for _, m := range actionParam.FindAllStringSubmatch(t, -1) {
		p := verify.ActionParam{Name: m[1]}
		f := strings.Fields(m[2])
		if len(f) == 2 && wholeNumber.MatchString(f[0]) && wholeNumber.MatchString(f[1]) {
			lo, _ := strconv.ParseInt(f[0], 10, 64)
			hi, _ := strconv.ParseInt(f[1], 10, 64)
			p.Min, p.Max = &lo, &hi
		} else {
			p.Choices = f
		}
		a.Params = append(a.Params, p)
	}
	return a, nil
}

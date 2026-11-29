// Package library is wmanager's library of ready scripts and jobs (library/), built into the server and
// wmanager-sign of the release it comes with: the panel copies an item into a group, as tools/groups.ps1 enable does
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
	"io/fs"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

//go:embed scripts jobs logon
var files embed.FS

// Item is an item of the library.
type Item struct {
	Name     string
	Revision int
	Summary  string
	Kind     string // script, job, logon, startup or event
	Every    string // a job's schedule as the library has it: hourly, daily or weekly
	Folder   string // the group's folder it goes in: scripts, jobs/<every>, logon, startup or events
	Path     string // in the library
	Text     []byte // as a group's copy is written (Copy)
}

// Kinds by the library's folder.
var places = []struct{ kind, every, dir string }{
	{"script", "", "scripts"}, {"job", "hourly", "jobs/hourly"}, {"job", "daily", "jobs/daily"},
	{"job", "weekly", "jobs/weekly"}, {"logon", "", "logon"}, {"startup", "", "startup"}, {"event", "", "events"},
}

// header is the first line, regardless of case as tools/groups.ps1 matches it
var header = regexp.MustCompile(`(?i)^# wmanager library: ([A-Za-z0-9._-]+), revision ([0-9]+)\s*$`)

// Header reads an item's first lines, as tools/groups.ps1 does (Get-LibraryHeader): its name, revision and summary;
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

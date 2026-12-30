// Command edgetitles writes the texts Microsoft Edge builds its windows' titles from, in each of its languages
// (agent/internal/activity/edge-titles.json; v1.5, part 44a): the separator before the profile's name and the one
// before "Microsoft Edge", the "and N more pages" its title adds for a window's other tabs (each plural form), and
// the marks of an InPrivate and a guest window. The agent takes Edge's suffix off a page title with them, whatever
// Edge's language (docs/v1.5.md, the browsers' page titles). The maintainer runs it on the Locales folder of a
// current Edge for Windows (C:\Program Files (x86)\Microsoft\Edge\Application\<version>\Locales) and commits what
// changed; nothing is fetched.
//
//	go run ./tools/edgetitles -edge <version> <Locales folder>
//
// The texts are found by their English ones in en-US.pak, as their ids change between Edge's versions. Edge's own
// suffix ("$1 - Microsoft Edge") must be one id; a text other parts of Edge have too ("$1 - $2" has 17 ids in Edge
// 159, translated apart) is taken by the id nearest to it, as Edge defines its window title's texts together. A
// language the file has and the folder hasn't is refused, unless -force.
package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"
)

const out = "agent/internal/activity/edge-titles.json"

// The English texts that name the ones wanted; more is found by its start and its words
var english = map[string]string{
	"join":      "$1 - $2",
	"edge":      "$1 - Microsoft\u200b Edge",
	"inprivate": "$1 - [InPrivate]",
	"guest":     "$1 - [Guest]",
}

// Titles is the file the agent embeds.
type Titles struct {
	Edge    string            `json:"edge"`
	Locales map[string]Locale `json:"locales"`
}

// Locale is one language's texts, as Edge has them: $1 and $2 its places, more an ICU plural of {0} and #.
type Locale struct {
	Join      string `json:"join"`
	Edge      string `json:"edge"`
	InPrivate string `json:"inprivate"`
	Guest     string `json:"guest"`
	More      string `json:"more"`
}

func main() {
	edge := flag.String("edge", "", "the version of Edge the Locales folder is from")
	force := flag.Bool("force", false, "write it though languages of the file there would go")
	flag.Parse()
	if *edge == "" || flag.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: go run ./tools/edgetitles -edge <version> <Locales folder>")
		os.Exit(2)
	}
	t, err := read(flag.Arg(0), *edge)
	if err == nil {
		err = write(out, t, *force)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "edgetitles:", err)
		os.Exit(1)
	}
	fmt.Printf("%s: %d languages of Edge %s\n", out, len(t.Locales), *edge)
}

func read(dir, edge string) (Titles, error) {
	en, err := readPak(filepath.Join(dir, "en-US.pak"))
	if err != nil {
		return Titles{}, err
	}
	found := map[string][]uint32{}
	for name, text := range english {
		if found[name] = idsOf(en, func(s string) bool { return s == text }); len(found[name]) == 0 {
			return Titles{}, fmt.Errorf("en-US.pak: no text %q", text)
		}
	}
	if found["more"] = idsOf(en, func(s string) bool {
		return strings.HasPrefix(s, "{1, plural,") && strings.Contains(s, "{0} and 1 more page}")
	}); len(found["more"]) == 0 {
		return Titles{}, errors.New(`en-US.pak: no text of "and N more pages"`)
	}
	if len(found["edge"]) != 1 {
		return Titles{}, fmt.Errorf("en-US.pak: Edge's suffix under %d ids %v, not one", len(found["edge"]), found["edge"])
	}
	edgeID := found["edge"][0]
	ids := map[string]uint32{}
	for _, name := range []string{"edge", "join", "more", "inprivate", "guest"} {
		ids[name] = nearest(found[name], edgeID)
		// Which id each text was taken from, for the maintainer to see in the run and in the file's diff: a pick
		// among several is by nearness alone
		fmt.Printf("%-9s id %d (of %d with its English text), %+d from Edge's suffix\n", name, ids[name],
			len(found[name]), int64(ids[name])-int64(edgeID))
	}
	files, err := filepath.Glob(filepath.Join(dir, "*.pak"))
	if err != nil {
		return Titles{}, err
	}
	t := Titles{Edge: edge, Locales: map[string]Locale{}}
	for _, f := range files {
		name := strings.TrimSuffix(filepath.Base(f), ".pak")
		if strings.Contains(name, "_") { // another part's strings (copilot_overlay_strings_<language>)
			continue
		}
		res, err := readPak(f)
		if err != nil {
			return Titles{}, err
		}
		l := Locale{Join: res[ids["join"]], Edge: res[ids["edge"]], InPrivate: res[ids["inprivate"]],
			Guest: res[ids["guest"]], More: res[ids["more"]]}
		if err := l.check(); err != nil {
			return Titles{}, fmt.Errorf("%s: %w", filepath.Base(f), err)
		}
		t.Locales[name] = l
	}
	if len(t.Locales) < 40 {
		return Titles{}, fmt.Errorf("%d languages in %s: not Edge's Locales folder", len(t.Locales), dir)
	}
	return t, nil
}

// check refuses a language whose texts don't have the places the agent takes them by
func (l Locale) check() error {
	switch {
	case !strings.HasPrefix(l.Join, "$1") || !strings.HasSuffix(l.Join, "$2"):
		return fmt.Errorf("the profile's separator %q", l.Join)
	case !strings.HasPrefix(l.Edge, "$1") || !strings.Contains(l.Edge, "Edge"):
		return fmt.Errorf("Edge's suffix %q", l.Edge)
	case !strings.HasPrefix(l.InPrivate, "$1"), !strings.HasPrefix(l.Guest, "$1"):
		return fmt.Errorf("the private marks %q, %q", l.InPrivate, l.Guest)
	case !strings.Contains(l.More, "plural") || !strings.Contains(l.More, "{0}"):
		return fmt.Errorf("the more pages' text %q", l.More)
	}
	return nil
}

// nearest is the id of list nearest to id (the lower of two as near).
func nearest(list []uint32, id uint32) uint32 {
	best := list[0]
	dist := func(a uint32) uint32 {
		if a > id {
			return a - id
		}
		return id - a
	}
	for _, c := range list[1:] {
		if dist(c) < dist(best) {
			best = c
		}
	}
	return best
}

func idsOf(res map[uint32]string, want func(string) bool) []uint32 {
	var ids []uint32
	for id, s := range res {
		if want(s) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// readPak reads a Chromium resource pack of version 5 as Edge writes it: after the version and the encoding (1,
// UTF-8), its counts of resources and aliases as 32-bit numbers, then each resource's id and offset (32 bits each),
// one more entry ending the last, then each alias's id and the index of the entry it shares (32 bits each), the
// resources' data right after them. Resources that aren't UTF-8 text are left out.
func readPak(path string) (map[uint32]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(b) < 16 || binary.LittleEndian.Uint32(b) != 5 || b[4] != 1 {
		return nil, fmt.Errorf("%s: not a resource pack of version 5 in UTF-8", path)
	}
	n, na := int(binary.LittleEndian.Uint32(b[8:])), int(binary.LittleEndian.Uint32(b[12:]))
	const table = 16
	aliases := table + 8*(n+1)
	data := aliases + 8*na
	if n <= 0 || n > len(b)/8 || na < 0 || na > len(b)/8 || data > len(b) ||
		int(binary.LittleEndian.Uint32(b[table+4:])) != data {
		return nil, fmt.Errorf("%s: %d resources and %d aliases don't fit it", path, n, na)
	}
	res := make(map[uint32]string, n+na)
	texts := make([]string, n)
	for i := range n {
		e := b[table+8*i:]
		id, from, to := binary.LittleEndian.Uint32(e), binary.LittleEndian.Uint32(e[4:]), binary.LittleEndian.Uint32(e[12:])
		if from > to || int(to) > len(b) {
			return nil, fmt.Errorf("%s: resource %d out of the file", path, id)
		}
		if v := b[from:to]; utf8.Valid(v) && !bytes.ContainsRune(v, 0) {
			res[id], texts[i] = string(v), string(v)
		}
	}
	for i := range na {
		a := b[aliases+8*i:]
		id, index := binary.LittleEndian.Uint32(a), int(binary.LittleEndian.Uint32(a[4:]))
		if index >= n {
			return nil, fmt.Errorf("%s: alias %d of entry %d, out of the table", path, id, index)
		}
		if texts[index] != "" {
			res[id] = texts[index]
		}
	}
	return res, nil
}

func write(path string, t Titles, force bool) error {
	b, err := json.MarshalIndent(t, "", " ") // its languages in order, a line each text
	if err != nil {
		return err
	}
	b = append(b, '\n')
	if old, err := os.ReadFile(path); err == nil {
		var was Titles
		if err := json.Unmarshal(old, &was); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		var gone []string
		for name := range was.Locales {
			if _, ok := t.Locales[name]; !ok {
				gone = append(gone, name)
			}
		}
		slices.Sort(gone)
		if len(gone) > 0 && !force {
			return fmt.Errorf("the languages %s would go: refused (-force writes it)", strings.Join(gone, ", "))
		}
	}
	tmp := path + ".new"
	if err := os.WriteFile(tmp, b, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

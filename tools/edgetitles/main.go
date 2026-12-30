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
// The texts are found by their English ones in en-US.pak, as their ids change between Edge's versions; several ids
// of one English text are taken only when each language has them the same. A language the file has and the folder
// hasn't is refused, unless -force.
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
	ids := map[string][]uint32{}
	for name, text := range english {
		if ids[name] = idsOf(en, func(s string) bool { return s == text }); len(ids[name]) == 0 {
			return Titles{}, fmt.Errorf("en-US.pak: no text %q", text)
		}
	}
	more := idsOf(en, func(s string) bool {
		return strings.HasPrefix(s, "{1, plural,") && strings.Contains(s, "{0} and 1 more page}")
	})
	if len(more) == 0 {
		return Titles{}, errors.New(`en-US.pak: no text of "and N more pages"`)
	}
	ids["more"] = more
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
		// One English text under several ids: those this language has must be one text in it too
		text := func(name string) (string, error) {
			v := ""
			for _, id := range ids[name] {
				switch t, ok := res[id]; {
				case !ok:
				case v == "":
					v = t
				case t != v:
					return "", fmt.Errorf("%s: the ids %v of %s differ", filepath.Base(f), ids[name], name)
				}
			}
			return v, nil
		}
		var l Locale
		for _, x := range []struct {
			name string
			to   *string
		}{{"join", &l.Join}, {"edge", &l.Edge}, {"inprivate", &l.InPrivate}, {"guest", &l.Guest}, {"more", &l.More}} {
			if *x.to, err = text(x.name); err != nil {
				return Titles{}, err
			}
		}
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

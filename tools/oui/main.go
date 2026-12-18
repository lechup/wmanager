// Command oui writes the makers' list the server ships with (server/internal/oui/oui.txt; v1.4, part 16c): each MAC
// address prefix the IEEE has assigned, MA-L (24 bits), MA-M (28), MA-S and IAB (36), with its organization's name,
// from the IEEE Registration Authority's public lists. The maintainer runs it before a release (docs/releases.md) and
// commits what changed; the server never fetches them itself (decided 2026-12-17).
//
//	go run ./tools/oui                 # downloads the four lists
//	go run ./tools/oui -from <folder>  # reads oui.csv, mam.csv, oui36.csv and iab.csv from a folder
//
// A list that lost more than 1 % of a length's prefixes against the file there is refused, unless -force.
package main

import (
	"bufio"
	"cmp"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// lists are the IEEE's lists: their registry, file and address, how many hex digits their prefixes have, and how
// many prefixes one must have at least (a page of an error, a list cut: refused).
var lists = []struct {
	registry, file, url string
	digits, least       int
}{
	{"MA-L", "oui.csv", "https://standards-oui.ieee.org/oui/oui.csv", 6, 30000},
	{"MA-M", "mam.csv", "https://standards-oui.ieee.org/oui28/mam.csv", 7, 5000},
	{"MA-S", "oui36.csv", "https://standards-oui.ieee.org/oui36/oui36.csv", 9, 5000},
	{"IAB", "iab.csv", "https://standards-oui.ieee.org/iab/iab.csv", 9, 4000},
}

// MaxName is the longest name kept, in characters.
const MaxName = 100

// MaxShrink is how much of a length's prefixes a new list may lose against the file there, without -force.
const MaxShrink = 0.01

func main() {
	from := flag.String("from", "", "a folder with oui.csv, mam.csv, oui36.csv and iab.csv (else they are downloaded)")
	out := flag.String("out", "server/internal/oui/oui.txt", "the file written")
	force := flag.Bool("force", false, "write it even when a length lost more than 1 % of its prefixes")
	flag.Parse()
	if err := run(*from, *out, *force); err != nil {
		fmt.Fprintln(os.Stderr, "oui:", err)
		os.Exit(1)
	}
}

func run(from, out string, force bool) error {
	names := map[string][]string{}
	var asOf time.Time
	for _, l := range lists {
		r, modified, err := open(from, l.file, l.url)
		if err != nil {
			return err
		}
		n, err := read(r, l.registry, l.digits, names)
		r.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", l.file, err)
		}
		if n < l.least {
			return fmt.Errorf("%s: only %d prefixes", l.file, n)
		}
		if modified.After(asOf) {
			asOf = modified
		}
	}
	// A prefix in a list more than once (a few old MA-L ones): its names, each once, in order
	entries := map[string]string{}
	for prefix, list := range names {
		slices.Sort(list)
		entries[prefix] = cut(strings.Join(slices.Compact(list), " / "))
	}
	if err := shrunk(out, entries, force); err != nil {
		return err
	}
	// MA-L's first, then MA-M's, then the 36-bit ones, each in order
	keys := slices.SortedFunc(maps.Keys(entries), func(a, b string) int { return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b)) })
	tmp, err := os.CreateTemp(filepath.Dir(out), ".oui.*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	w := bufio.NewWriter(tmp)
	fmt.Fprintf(w, "# The makers of MAC address prefixes: the IEEE Registration Authority's public lists MA-L, MA-M, MA-S and\n")
	fmt.Fprintf(w, "# IAB (standards-oui.ieee.org), as of %s. Written by tools/oui: each line a prefix's hex digits, a tab,\n",
		asOf.UTC().Format("2006-01-02"))
	fmt.Fprintf(w, "# the organization's name. Private ones, the IEEE's own blocks it divides, and prefixes of local or group\n")
	fmt.Fprintf(w, "# addresses are left out.\n")
	for _, k := range keys {
		fmt.Fprintf(w, "%s\t%s\n", k, entries[k])
	}
	if err := w.Flush(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), out); err != nil {
		return err
	}
	fmt.Printf("%s: %d prefixes, as of %s\n", out, len(keys), asOf.UTC().Format("2006-01-02"))
	return nil
}

// shrunk refuses lists that lost more than MaxShrink of a length's prefixes against the file there (none: any), unless
// forced: a short list the IEEE served for a while, or an old copy, would drop makers in a diff nobody reads whole.
func shrunk(out string, entries map[string]string, force bool) error {
	b, err := os.ReadFile(out)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	had, has := map[int]int{}, map[int]int{}
	for line := range strings.Lines(string(b)) {
		if prefix, _, ok := strings.Cut(line, "\t"); ok && !strings.HasPrefix(line, "#") {
			had[len(prefix)]++
		}
	}
	for k := range entries {
		has[len(k)]++
	}
	for _, n := range slices.Sorted(maps.Keys(had)) {
		if float64(has[n]) < float64(had[n])*(1-MaxShrink) {
			if !force {
				return fmt.Errorf("the prefixes of %d hex digits would go from %d to %d (-force writes it)", n, had[n], has[n])
			}
			fmt.Fprintf(os.Stderr, "oui: the prefixes of %d hex digits go from %d to %d\n", n, had[n], has[n])
		}
	}
	return nil
}

// open opens a list, with when it was last changed: from the folder given (the file's time), else downloaded (its
// Last-Modified, else now).
func open(from, file, url string) (io.ReadCloser, time.Time, error) {
	if from != "" {
		f, err := os.Open(filepath.Join(from, file))
		if err != nil {
			return nil, time.Time{}, err
		}
		st, err := f.Stat()
		if err != nil {
			f.Close()
			return nil, time.Time{}, err
		}
		return f, st.ModTime(), nil
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, time.Time{}, err
	}
	req.Header.Set("User-Agent", "wmanager-oui-tool")
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		return nil, time.Time{}, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, time.Time{}, fmt.Errorf("%s: %s", url, resp.Status)
	}
	modified, err := http.ParseTime(resp.Header.Get("Last-Modified"))
	if err != nil {
		modified = time.Now()
	}
	return resp.Body, modified, nil
}

// read reads a list's prefixes' names into names (each cleaned: one line, no control characters); it returns how many
// prefixes it had. A prefix of a local or group address (its first byte's two low bits) is left out: no address of a
// maker's has them.
func read(r io.Reader, registry string, digits int, names map[string][]string) (int, error) {
	c := csv.NewReader(r)
	c.FieldsPerRecord = -1
	header, err := c.Read()
	if err != nil {
		return 0, err
	}
	if len(header) > 0 {
		header[0] = strings.TrimPrefix(header[0], "\uFEFF")
	}
	if len(header) < 3 || header[0] != "Registry" || header[1] != "Assignment" || header[2] != "Organization Name" {
		return 0, errors.New("not the IEEE's list")
	}
	n := 0
	for {
		rec, err := c.Read()
		if err == io.EOF {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		if len(rec) < 3 || rec[0] != registry {
			return n, fmt.Errorf("a line of another list: %q", rec)
		}
		prefix := strings.ToUpper(strings.TrimSpace(rec[1]))
		if len(prefix) != digits || strings.Trim(prefix, "0123456789ABCDEF") != "" {
			return n, fmt.Errorf("a prefix that isn't one: %q", rec[1])
		}
		n++
		name := clean(rec[2])
		if name == "" || strings.EqualFold(name, "Private") || strings.EqualFold(name, "IEEE Registration Authority") ||
			strings.IndexByte("0123456789ABCDEF", prefix[1])&3 != 0 {
			continue
		}
		names[prefix] = append(names[prefix], name)
	}
}

// clean makes a name one line of printable characters, its spaces single (bytes that aren't UTF-8: U+FFFD).
func clean(s string) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }), " ")
}

// cut cuts a name to MaxName characters.
func cut(s string) string {
	if utf8.RuneCountInString(s) > MaxName {
		s = strings.TrimSpace(string([]rune(s)[:MaxName]))
	}
	return s
}

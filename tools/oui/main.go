// Command oui writes the makers' list the server ships with (server/internal/oui/oui.txt; v1.4, part 16c): each MAC
// address prefix the IEEE has assigned, MA-L (24 bits), MA-M (28) and MA-S (36), with its organization's name, from
// the IEEE Registration Authority's public lists. The maintainer runs it before a release (docs/releases.md) and
// commits what changed; the server never fetches them itself (decided 2026-12-17).
//
//	go run ./tools/oui                 # downloads the three lists
//	go run ./tools/oui -from <folder>  # reads oui.csv, mam.csv and oui36.csv from a folder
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

// lists are the IEEE's lists: their registry, file and address, and how many hex digits their prefixes have.
var lists = []struct {
	registry, file, url string
	digits              int
}{
	{"MA-L", "oui.csv", "https://standards-oui.ieee.org/oui/oui.csv", 6},
	{"MA-M", "mam.csv", "https://standards-oui.ieee.org/oui28/mam.csv", 7},
	{"MA-S", "oui36.csv", "https://standards-oui.ieee.org/oui36/oui36.csv", 9},
}

// MaxName is the longest name kept, in characters.
const MaxName = 100

// leastEntries is how many prefixes a list must have at least (a page of an error, a cut download: refused).
var leastEntries = map[string]int{"MA-L": 20000, "MA-M": 2000, "MA-S": 2000}

func main() {
	from := flag.String("from", "", "a folder with oui.csv, mam.csv and oui36.csv (else they are downloaded)")
	out := flag.String("out", "server/internal/oui/oui.txt", "the file written")
	flag.Parse()
	if err := run(*from, *out); err != nil {
		fmt.Fprintln(os.Stderr, "oui:", err)
		os.Exit(1)
	}
}

func run(from, out string) error {
	entries := map[string]string{}
	for _, l := range lists {
		r, err := open(from, l.file, l.url)
		if err != nil {
			return err
		}
		n, err := read(r, l.registry, l.digits, entries)
		r.Close()
		if err != nil {
			return fmt.Errorf("%s: %w", l.file, err)
		}
		if n < leastEntries[l.registry] {
			return fmt.Errorf("%s: only %d prefixes", l.file, n)
		}
	}
	// MA-L's first, then MA-M's, then MA-S's, each in order
	keys := slices.SortedFunc(maps.Keys(entries), func(a, b string) int { return cmp.Or(cmp.Compare(len(a), len(b)), cmp.Compare(a, b)) })
	tmp, err := os.CreateTemp(filepath.Dir(out), ".oui.*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	w := bufio.NewWriter(tmp)
	fmt.Fprintf(w, "# The makers of MAC address prefixes: the IEEE Registration Authority's public lists MA-L, MA-M and MA-S\n")
	fmt.Fprintf(w, "# (standards-oui.ieee.org), as of %s. Written by tools/oui: each line a prefix's hex digits, a tab, the\n",
		time.Now().UTC().Format("2006-01-02"))
	fmt.Fprintf(w, "# organization's name. Private ones, and the IEEE's own blocks it divides into MA-M and MA-S, are left out.\n")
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
	fmt.Printf("%s: %d prefixes\n", out, len(keys))
	return nil
}

// open opens a list: from the folder given, else downloaded.
func open(from, file, url string) (io.ReadCloser, error) {
	if from != "" {
		return os.Open(filepath.Join(from, file))
	}
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "wmanager-oui-tool")
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return resp.Body, nil
}

// read reads a list's prefixes into entries (the name cleaned: one line, no control characters, at most MaxName
// characters); it returns how many it had.
func read(r io.Reader, registry string, digits int, entries map[string]string) (int, error) {
	c := csv.NewReader(r)
	c.FieldsPerRecord = -1
	header, err := c.Read()
	if err != nil {
		return 0, err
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
		if name == "" || strings.EqualFold(name, "Private") || strings.EqualFold(name, "IEEE Registration Authority") {
			continue
		}
		entries[prefix] = name
	}
}

// clean makes a name one line of printable characters, its spaces single, at most MaxName characters.
func clean(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || !unicode.IsPrint(r) }), " ")
	if utf8.RuneCountInString(s) > MaxName {
		s = strings.TrimSpace(string([]rune(s)[:MaxName]))
	}
	return s
}

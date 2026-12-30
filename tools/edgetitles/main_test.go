package main

import (
	"encoding/binary"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// pak writes a resource pack as Edge does: version 5, UTF-8, the counts as 32-bit numbers, each entry an id and an
// offset of 32 bits, one more entry ending the last, then the aliases (an id and the index of an entry).
func pak(t *testing.T, path string, res map[uint32]string) { pakAliases(t, path, res, nil) }

func pakAliases(t *testing.T, path string, res map[uint32]string, aliases map[uint32]uint32) {
	t.Helper()
	ids := make([]uint32, 0, len(res))
	for id := range res {
		ids = append(ids, id)
	}
	for i := range ids { // in order, as Edge's are
		for j := i + 1; j < len(ids); j++ {
			if ids[j] < ids[i] {
				ids[i], ids[j] = ids[j], ids[i]
			}
		}
	}
	head := 16 + 8*(len(ids)+1) + 8*len(aliases)
	b := make([]byte, head)
	binary.LittleEndian.PutUint32(b, 5)
	b[4] = 1
	binary.LittleEndian.PutUint32(b[8:], uint32(len(ids)))
	binary.LittleEndian.PutUint32(b[12:], uint32(len(aliases)))
	at := 16 + 8*(len(ids)+1)
	for alias, target := range aliases {
		index := -1
		for i, id := range ids {
			if id == target {
				index = i
			}
		}
		binary.LittleEndian.PutUint32(b[at:], alias)
		binary.LittleEndian.PutUint32(b[at+4:], uint32(index))
		at += 8
	}
	off := head
	var data []byte
	for i, id := range ids {
		binary.LittleEndian.PutUint32(b[16+8*i:], id)
		binary.LittleEndian.PutUint32(b[20+8*i:], uint32(off))
		data = append(data, res[id]...)
		off += len(res[id])
	}
	binary.LittleEndian.PutUint32(b[16+8*len(ids):], 0)
	binary.LittleEndian.PutUint32(b[20+8*len(ids):], uint32(off))
	if err := os.WriteFile(path, append(b, data...), 0o644); err != nil {
		t.Fatal(err)
	}
}

func locales(t *testing.T, n int) string {
	dir := t.TempDir()
	en := map[uint32]string{
		7:   "Something else",
		253: "$1 - $2", 254: "$1 - Microsoft​ Edge", 1195: "$1 - [InPrivate]", 1196: "$1 - [Guest]",
		1194: "{1, plural,\n =1 {{0} and 1 more page}\n other {{0} and # more pages}}",
		900:  "{1, plural, =1 {{0} and 1 more tab}}",
	}
	pak(t, filepath.Join(dir, "en-US.pak"), en)
	pl := map[uint32]string{253: "$1 — $2", 254: "$1 — Microsoft​ Edge", 1195: "$1 — [InPrivate]",
		1196: "$1 — [Gość]", 1194: "{1, plural,\n =1 {{0} i jeszcze 1 strona}\n other {{0} i jeszcze # strona}}"}
	pak(t, filepath.Join(dir, "pl.pak"), pl)
	pak(t, filepath.Join(dir, "copilot_overlay_strings_pl.pak"), map[uint32]string{1: "x"})
	for i := range n {
		pak(t, filepath.Join(dir, fmt.Sprintf("x%02d.pak", i)), en)
	}
	return dir
}

func TestRead(t *testing.T) {
	ti, err := read(locales(t, 40), "159.0.4402.78")
	if err != nil {
		t.Fatal(err)
	}
	pl := ti.Locales["pl"]
	if len(ti.Locales) != 42 || ti.Edge != "159.0.4402.78" || pl.Join != "$1 — $2" || pl.Guest != "$1 — [Gość]" ||
		!strings.Contains(pl.More, "i jeszcze # strona") {
		t.Fatalf("%d languages, pl %+v", len(ti.Locales), pl)
	}
	if _, ok := ti.Locales["copilot_overlay_strings_pl"]; ok {
		t.Error("another part's strings taken as a language")
	}
	if _, err := read(locales(t, 3), "1"); err == nil || !strings.Contains(err.Error(), "not Edge's Locales") {
		t.Errorf("a folder of 5 languages: %v", err)
	}
}

func TestReadRefusesALanguageWithoutItsPlaces(t *testing.T) {
	dir := locales(t, 40)
	pak(t, filepath.Join(dir, "xx.pak"), map[uint32]string{253: "$2 - $1", 254: "$1 - Microsoft​ Edge",
		1195: "$1 - [InPrivate]", 1196: "$1 - [G]", 1194: "{1, plural, other {{0} +#}}"})
	if _, err := read(dir, "1"); err == nil || !strings.Contains(err.Error(), "xx.pak") {
		t.Fatalf("%v", err)
	}
}

func TestReadPakRefusesOtherFiles(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "a.pak")
	os.WriteFile(p, []byte{4, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, 0o644)
	if _, err := readPak(p); err == nil {
		t.Error("version 4 taken")
	}
	b := make([]byte, 16)
	binary.LittleEndian.PutUint32(b, 5)
	b[4] = 1
	binary.LittleEndian.PutUint32(b[8:], 1000)
	os.WriteFile(p, b, 0o644)
	if _, err := readPak(p); err == nil {
		t.Error("more resources than the file holds taken")
	}
	binary.LittleEndian.PutUint32(b[8:], 1)
	binary.LittleEndian.PutUint32(b[12:], 0xffffffff)
	os.WriteFile(p, b, 0o644)
	if _, err := readPak(p); err == nil {
		t.Error("more aliases than the file holds taken")
	}
}

func TestWriteRefusesLosingLanguages(t *testing.T) {
	p := filepath.Join(t.TempDir(), "edge-titles.json")
	big := Titles{Edge: "1", Locales: map[string]Locale{}}
	for i := range 50 {
		big.Locales[fmt.Sprint(i)] = Locale{Join: "$1 - $2"}
	}
	if err := write(p, big, false); err != nil {
		t.Fatal(err)
	}
	less := Titles{Edge: "2", Locales: map[string]Locale{}}
	for i := range 49 {
		less.Locales[fmt.Sprint(i)] = Locale{Join: "$1 - $2"}
	}
	if err := write(p, less, false); err == nil || !strings.Contains(err.Error(), "the languages 49 would go") {
		t.Fatalf("one language lost: %v", err)
	}
	b, _ := os.ReadFile(p)
	var was Titles
	if json.Unmarshal(b, &was) != nil || was.Edge != "1" {
		t.Fatalf("the file changed: %s", b)
	}
	if err := write(p, less, true); err != nil {
		t.Fatalf("-force: %v", err)
	}
}

// A text stored as an alias of another entry is read; an English text under several ids (other parts of Edge's
// "$1 - $2") is taken by the id nearest to Edge's suffix, which must be one
func TestAliases(t *testing.T) {
	dir := locales(t, 40)
	en := map[uint32]string{253: "$1 - $2", 254: "$1 - Microsoft\u200b Edge", 1195: "$1 - [InPrivate]",
		1196: "$1 - [Guest]", 1194: "{1, plural,\n =1 {{0} and 1 more page}\n other {{0} and # more pages}}",
		9000: "$1 - $2"}
	pakAliases(t, filepath.Join(dir, "en-US.pak"), en, map[uint32]uint32{3000: 253}) // 3000 is "$1 - $2" too
	pl := map[uint32]string{253: "$1 — $2", 254: "$1 — Microsoft\u200b Edge", 1195: "$1 — [InPrivate]",
		1196: "$1 — [Gość]", 1194: "{1, plural,\n other {{0} i jeszcze # strona}}", 3000: "$1 / $2", 9000: "$1: $2"}
	pak(t, filepath.Join(dir, "pl.pak"), pl)
	ti, err := read(dir, "1")
	if err != nil || ti.Locales["pl"].Join != "$1 — $2" {
		t.Fatalf("%v %+v", err, ti.Locales["pl"])
	}
	res, err := readPak(filepath.Join(dir, "en-US.pak"))
	if err != nil || res[3000] != "$1 - $2" {
		t.Fatalf("the alias: %q %v", res[3000], err)
	}
	en[255] = "$1 - Microsoft\u200b Edge" // Edge's suffix twice: which is the title's isn't known
	pak(t, filepath.Join(dir, "en-US.pak"), en)
	if _, err := read(dir, "1"); err == nil || !strings.Contains(err.Error(), "not one") {
		t.Fatalf("Edge's suffix under two ids: %v", err)
	}
}

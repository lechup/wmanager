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
// offset of 32 bits, one more entry ending the last.
func pak(t *testing.T, path string, res map[uint32]string) {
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
	head := 16 + 8*(len(ids)+1)
	b := make([]byte, head)
	binary.LittleEndian.PutUint32(b, 5)
	b[4] = 1
	binary.LittleEndian.PutUint32(b[8:], uint32(len(ids)))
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
}

func TestWriteRefusesLosingLanguages(t *testing.T) {
	p := filepath.Join(t.TempDir(), "edge-titles.json")
	big := Titles{Edge: "1", Locales: map[string]Locale{}}
	for i := range 50 {
		big.Locales[fmt.Sprint(i)] = Locale{Join: "$1 - $2"}
	}
	if err := write(p, big); err != nil {
		t.Fatal(err)
	}
	small := Titles{Edge: "2", Locales: map[string]Locale{"a": {}}}
	if err := write(p, small); err == nil {
		t.Fatal("49 of 50 languages lost: written")
	}
	b, _ := os.ReadFile(p)
	var was Titles
	if json.Unmarshal(b, &was) != nil || was.Edge != "1" {
		t.Fatalf("the file changed: %s", b)
	}
}

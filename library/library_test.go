package library

import (
	"bytes"
	"strings"
	"testing"
)

func TestItems(t *testing.T) {
	items := Items()
	if len(items) < 5 {
		t.Fatalf("%d items", len(items))
	}
	names := map[string]bool{}
	for _, it := range items {
		if names[strings.ToLower(it.Name)] {
			t.Errorf("%s twice", it.Name)
		}
		names[strings.ToLower(it.Name)] = true
		if it.Revision < 1 || it.Summary == "" || it.Folder == "" || !bytes.HasPrefix(it.Text, []byte("\ufeff# wmanager library: ")) ||
			!bytes.HasSuffix(it.Text, []byte("\r\n")) || bytes.Contains(bytes.ReplaceAll(it.Text, []byte("\r\n"), nil), []byte("\n")) {
			t.Errorf("%s: %+v", it.Name, it)
		}
	}
	p, ok := Find("POWER")
	if !ok || p.Kind != "script" || p.Folder != "scripts" {
		t.Fatalf("power: %+v %v", p, ok)
	}
	if j, ok := Find("system-report"); !ok || j.Kind != "job" || j.Every != "daily" || j.Folder != "jobs/daily" {
		t.Fatalf("system-report: %+v", j)
	}
}

func TestHeaderAndCopy(t *testing.T) {
	name, rev, summary, ok := Header([]byte("\ufeff# wmanager library: power, revision 12\r\n# Power: the plan.\r\nrest"))
	if !ok || name != "power" || rev != 12 || summary != "Power: the plan." {
		t.Fatalf("%q %d %q %v", name, rev, summary, ok)
	}
	if _, _, _, ok := Header([]byte("# WMANAGER LIBRARY: power, revision 1")); !ok {
		t.Error("the first line in capitals not read, as tools/groups.ps1 reads it")
	}
	for _, bad := range []string{"# wmanager library: a b, revision 1", "# wmanager library: power", "Write-Output 1"} {
		if _, _, _, ok := Header([]byte(bad)); ok {
			t.Errorf("%q read as an item", bad)
		}
	}
	if got := Copy([]byte("a\nb\r\nc")); string(got) != "\ufeffa\r\nb\r\nc\r\n" {
		t.Fatalf("%q", got)
	}
	if got := Copy([]byte("\ufeffa\r\n")); string(got) != "\ufeffa\r\n" {
		t.Fatalf("%q", got)
	}
}

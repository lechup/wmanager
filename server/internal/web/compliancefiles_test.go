package web

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/server/internal/compliance"
)

func sampleReport(n int) compliance.Report {
	set := compliance.Defaults()
	r := compliance.Report{At: time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC), Settings: set, Checked: compliance.Table.Checked}
	for i := range n {
		row := compliance.Row{Computer: fmt.Sprintf("%064d", i), Name: fmt.Sprintf("BIURO-ŻÓŁĆ-%03d", i)}
		for _, c := range set.Checks {
			res := compliance.Result{Check: c, Status: compliance.OK}
			if c == compliance.Firewall && i%3 == 0 {
				res = compliance.Result{Check: c, Status: compliance.Fail, Reason: "off", Args: []string{"Public"}}
			}
			if c == compliance.Admins {
				res = compliance.Result{Check: c, Status: compliance.Unknown, Reason: "notset"}
			}
			row.Results = append(row.Results, res)
		}
		r.Rows = append(r.Rows, row)
	}
	if n > 0 {
		r.Rows[0].Name = "=cmd|' /C calc'!A0" // a computer's name taken for a formula
	}
	for _, c := range set.Checks {
		r.Summary = append(r.Summary, compliance.Summary{Check: c, OK: n})
	}
	return r
}

// The CSV: a row per computer and check, in the language, a name kept from being taken for a formula.
func TestComplianceCSV(t *testing.T) {
	b := ComplianceCSV("pl", sampleReport(3))
	if !bytes.HasPrefix(b, []byte("\xef\xbb\xbf")) {
		t.Fatal("no byte order mark")
	}
	rows, err := csv.NewReader(bytes.NewReader(b[3:])).ReadAll()
	if err != nil || len(rows) != 1+3*len(compliance.Checks) || rows[0][0] != "Komputer" {
		t.Fatalf("%d rows %v: %q", len(rows), err, rows[:1])
	}
	if rows[1][0] != "'=cmd|' /C calc'!A0" {
		t.Fatalf("a formula: %q", rows[1][0])
	}
	if !strings.Contains(string(b), "Zapora,Niezgodne,wyłączona: Public") {
		t.Fatalf("the words: %s", b)
	}
}

// The PDF: pages as many as its rows need, its text in the language's letters (pdftotext reads it back).
func TestCompliancePDF(t *testing.T) {
	for _, lang := range []string{"pl", "ro"} {
		b, err := CompliancePDF(lang, "Acme Sp. z o.o.", sampleReport(120))
		if err != nil || !bytes.HasPrefix(b, []byte("%PDF-")) {
			t.Fatalf("%s: %v %.20q", lang, err, b)
		}
		if _, err := exec.LookPath("pdftotext"); err != nil {
			continue
		}
		p := filepath.Join(t.TempDir(), "r.pdf")
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		out, err := exec.Command("pdftotext", "-layout", p, "-").Output()
		if err != nil {
			t.Fatal(err)
		}
		want := map[string][]string{
			"pl": {"Raport zgodności · Acme Sp. z o.o.", "BIURO-ŻÓŁĆ-119", "Zapora: Niezgodne (wyłączona: Public)"},
			"ro": {"Raport de conformitate", "Paravan de protecție: Neconform (dezactivat: Public)", "Verificări fixe"},
		}[lang]
		for _, w := range want {
			if !strings.Contains(string(out), w) {
				t.Errorf("%s: %q not in:\n%.3000s", lang, w, out)
			}
		}
		if pages := bytes.Count(out, []byte("\f")); pages < 3 {
			t.Errorf("%s: %d pages", lang, pages)
		}
	}
	// No computer: said so, not "every check is ok"
	empty := sampleReport(0)
	b, err := CompliancePDF("en", "Acme", empty)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := exec.LookPath("pdftotext"); err == nil {
		p := filepath.Join(t.TempDir(), "e.pdf")
		os.WriteFile(p, b, 0o600)
		out, _ := exec.Command("pdftotext", p, "-").Output()
		if !strings.Contains(string(out), "No computer.") || strings.Contains(string(out), "Every check is ok.") {
			t.Fatalf("no computer:\n%s", out)
		}
	}
}

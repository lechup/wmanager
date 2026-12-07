package web

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strings"

	"github.com/signintech/gopdf"

	"github.com/lechup/wmanager/server/internal/compliance"
	"github.com/lechup/wmanager/server/internal/fonts"
)

// The compliance report's files (v1.2, requirement 14): CSV, one row per computer and check, and a PDF the server
// makes (signintech/gopdf, MIT; DejaVu Sans, fonts), with each check's counts, each computer's results as marks, and
// the words of those not ok; in a language of the panel.

// resultWord is a result's word: ok, failed, unknown.
func resultWord(lang, status string) string { return translate(lang, "compliance."+status) }

// ComplianceCSV is the report as CSV (UTF-8 with its byte order mark, for spreadsheets): computer, check, result,
// what of it, and the computer's newest inventory.
func ComplianceCSV(lang string, r compliance.Report) []byte {
	var b bytes.Buffer
	b.WriteString("\ufeff")
	w := csv.NewWriter(&b)
	w.Write([]string{translate(lang, "company.computer"), translate(lang, "compliance.check"), translate(lang, "compliance.result"),
		translate(lang, "compliance.detail"), translate(lang, "compliance.reported")})
	for _, row := range r.Rows {
		reported := ""
		if row.ReportedAt != nil {
			reported = row.ReportedAt.UTC().Format("2006-01-02 15:04 UTC")
		}
		for _, res := range row.Results {
			w.Write([]string{csvSafe(row.Name), translate(lang, "compliance.c."+res.Check), resultWord(lang, res.Status),
				csvSafe(ResultText(lang, res)), reported})
		}
	}
	w.Flush()
	return b.Bytes()
}

// csvSafe keeps a value a computer reported from being taken for a formula by a spreadsheet.
func csvSafe(s string) string {
	if s != "" && strings.ContainsRune("=+-@\t\r", rune(s[0])) {
		return "'" + s
	}
	return s
}

// CompliancePDF is the report as a PDF (A4, landscape): the company's name, when, the support table's date and what a
// hacked server can do; each check's counts; each computer's marks; the words of those not ok.
func CompliancePDF(lang, company string, r compliance.Report) ([]byte, error) {
	const (
		w, h        = 841.89, 595.28
		margin      = 36.0
		lineH       = 13.0
		nameW       = 150.0
		maxY        = h - margin
		fontName    = "dejavu"
		titleSize   = 16
		textSize    = 9
		markOK      = "✓"
		markFail    = "✗"
		markUnknown = "?"
	)
	pdf := &gopdf.GoPdf{}
	pdf.Start(gopdf.Config{PageSize: gopdf.Rect{W: w, H: h}})
	pdf.SetInfo(gopdf.PdfInfo{Title: translate(lang, "compliance.title") + " · " + company, Creator: "wmanager", Producer: "wmanager",
		CreationDate: r.At})
	if err := pdf.AddTTFFontData(fontName, fonts.DejaVuSans); err != nil {
		return nil, err
	}
	y := 0.0
	page := func() {
		pdf.AddPage()
		y = margin
	}
	text := func(size float64, s string, x, width float64) error {
		if err := pdf.SetFont(fontName, "", size); err != nil {
			return err
		}
		for _, l := range wrap(pdf, s, width) {
			if y+lineH > maxY {
				page()
			}
			pdf.SetXY(x, y)
			if err := pdf.Cell(nil, l); err != nil {
				return err
			}
			y += size * 1.45
		}
		return nil
	}
	mark := func(status string) (string, [3]uint8) {
		switch status {
		case compliance.OK:
			return markOK, [3]uint8{0, 110, 0}
		case compliance.Fail:
			return markFail, [3]uint8{180, 0, 0}
		}
		return markUnknown, [3]uint8{110, 110, 110}
	}
	page()
	if err := text(titleSize, translate(lang, "compliance.title")+" · "+company, margin, w-2*margin); err != nil {
		return nil, err
	}
	y += 4
	for _, s := range []string{translate(lang, "compliance.at", r.At.UTC().Format("2006-01-02 15:04 UTC"), r.Checked), translate(lang, "compliance.intro")} {
		if err := text(textSize, s, margin, w-2*margin); err != nil {
			return nil, err
		}
	}
	// Each check's counts
	y += 8
	if err := text(12, translate(lang, "compliance.summary"), margin, w-2*margin); err != nil {
		return nil, err
	}
	cols := []float64{margin, margin + 220, margin + 300, margin + 380}
	head := []string{translate(lang, "compliance.check"), translate(lang, "compliance.ok"), translate(lang, "compliance.fail"),
		translate(lang, "compliance.unknown")}
	row := func(cells []string) error {
		if y+lineH > maxY {
			page()
		}
		if err := pdf.SetFont(fontName, "", textSize); err != nil {
			return err
		}
		for i, c := range cells {
			pdf.SetXY(cols[i], y)
			if err := pdf.Cell(nil, c); err != nil {
				return err
			}
		}
		y += lineH
		return nil
	}
	if err := row(head); err != nil {
		return nil, err
	}
	for _, sm := range r.Summary {
		if err := row([]string{translate(lang, "compliance.c."+sm.Check), fmt.Sprint(sm.OK), fmt.Sprint(sm.Fail), fmt.Sprint(sm.Unknown)}); err != nil {
			return nil, err
		}
	}
	// Each computer's marks, a column a check
	y += 8
	if err := text(12, translate(lang, "compliance.computers"), margin, w-2*margin); err != nil {
		return nil, err
	}
	checks := r.Settings.Checks
	colW := 0.0
	if len(checks) > 0 {
		colW = (w - 2*margin - nameW) / float64(len(checks))
	}
	header := func() error {
		if err := pdf.SetFont(fontName, "", 7); err != nil {
			return err
		}
		pdf.SetTextColor(0, 0, 0)
		pdf.SetXY(margin, y)
		pdf.Cell(nil, translate(lang, "company.computer"))
		for i, c := range checks { // a check's name in two lines at most
			lines := wrap(pdf, translate(lang, "compliance.c."+c), colW-4)
			for j, l := range lines[:min(2, len(lines))] {
				pdf.SetXY(margin+nameW+float64(i)*colW, y+float64(j)*9)
				pdf.Cell(nil, l)
			}
		}
		y += lineH + 9
		return nil
	}
	if y+3*lineH+9 > maxY { // the header not alone at a page's end
		page()
	}
	if err := header(); err != nil {
		return nil, err
	}
	for _, rw := range r.Rows {
		if y+lineH > maxY {
			page()
			if err := header(); err != nil {
				return nil, err
			}
		}
		if err := pdf.SetFont(fontName, "", textSize); err != nil {
			return nil, err
		}
		pdf.SetTextColor(0, 0, 0)
		name := wrap(pdf, rw.Name, nameW-6)[0]
		pdf.SetXY(margin, y)
		pdf.Cell(nil, name)
		for i, res := range rw.Results {
			m, c := mark(res.Status)
			pdf.SetTextColor(c[0], c[1], c[2])
			pdf.SetXY(margin+nameW+float64(i)*colW, y)
			pdf.Cell(nil, m)
		}
		pdf.SetTextColor(0, 0, 0)
		y += lineH
	}
	// The words of those not ok
	y += 8
	if err := text(12, translate(lang, "compliance.details"), margin, w-2*margin); err != nil {
		return nil, err
	}
	none := true
	for _, rw := range r.Rows {
		for _, res := range rw.Results {
			if res.Status == compliance.OK {
				continue
			}
			none = false
			m, _ := mark(res.Status)
			line := fmt.Sprintf("%s %s · %s: %s", m, rw.Name, translate(lang, "compliance.c."+res.Check), resultWord(lang, res.Status))
			if t := ResultText(lang, res); t != "" {
				line += " (" + t + ")"
			}
			if err := text(textSize, line, margin, w-2*margin); err != nil {
				return nil, err
			}
		}
	}
	if none {
		key := "compliance.allok"
		switch {
		case len(checks) == 0:
			key = "compliance.nochecks"
		case len(r.Rows) == 0:
			key = "compliance.none"
		}
		if err := text(textSize, translate(lang, key), margin, w-2*margin); err != nil {
			return nil, err
		}
	}
	return pdf.GetBytesPdf(), nil
}

// wrap splits a text into lines of at most the width in the PDF's font, at spaces (a word wider than a line split
// where it must).
func wrap(pdf *gopdf.GoPdf, text string, width float64) []string {
	fits := func(s string) bool { w, err := pdf.MeasureTextWidth(s); return err == nil && w <= width }
	var out []string
	line := ""
	for _, word := range strings.Fields(text) {
		switch {
		case line == "" && fits(word):
			line = word
		case line != "" && fits(line+" "+word):
			line += " " + word
		default:
			if line != "" {
				out = append(out, line)
				line = ""
			}
			if fits(word) {
				line = word
				continue
			}
			parts, err := pdf.SplitText(word, width)
			if err != nil || len(parts) == 0 {
				parts = []string{word}
			}
			out = append(out, parts[:len(parts)-1]...)
			line = parts[len(parts)-1]
		}
	}
	if line != "" || len(out) == 0 {
		out = append(out, line)
	}
	return out
}

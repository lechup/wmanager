package web

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/records"
)

// The hardware records and the employees as CSV (v1.3, requirement 35, 35b): out in the panel's language, and in with
// the columns named in any of its languages (or by their keys), so that a file downloaded is taken back as it is.

// MaxImportFile is how large a file to import may be.
const MaxImportFile = 2 << 20

// The messages that name each column, by its key.
var (
	recordHeaders = map[string]string{"computer": "company.computer", "serial": "records.serial", "model": "records.model",
		"employee": "records.employee", "account": "employees.account", "site": "records.site", "asset_tag": "records.asset_tag",
		"purchased": "records.purchased", "supplier": "records.supplier", "invoice": "records.invoice", "warranty": "records.warranty",
		"notes": "records.notes"}
	employeeHeaders = map[string]string{"name": "employees.name", "email": "employees.email", "account": "employees.account",
		"site": "records.site", "joined": "employees.joined", "left": "employees.leftdate", "notes": "records.notes"}
)

// ImportResult is a file's import as the page says it: its counts, or why nothing was taken (a message, or the rows').
type ImportResult struct {
	Done    *records.Imported
	Error   string // a message's key, with Arg
	Arg     string
	Rows    []string // each row's message, in the page's language
	ForFile string   // "records" or "employees": which form it was
}

// csvWrite is a CSV file as the panel gives them: UTF-8 with its mark (for spreadsheets), values a spreadsheet
// would take for a formula quoted.
func csvWrite(rows [][]string) []byte {
	var b bytes.Buffer
	b.WriteString("\ufeff")
	w := csv.NewWriter(&b)
	for _, r := range rows {
		for i := range r {
			r[i] = csvSafe(r[i])
		}
		w.Write(r)
	}
	w.Flush()
	return b.Bytes()
}

func csvSend(w http.ResponseWriter, name string, body []byte) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Write(body)
}

func (s *Server) recordsCSV(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	list, err := records.List(r.Context(), s.Store, ses.AccountID, c.ID, nil)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	employees, windows, sites, err := s.recordNames(r, ses, c)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	csvSend(w, "records.csv", csvWrite(recordRows(s.language(w, r), list, employees, windows, sites)))
}

// recordRows are the records as their CSV has them, the headers in the language given: employees, windows and sites
// name them by their ids.
func recordRows(lang string, list []records.Record, employees, windows, sites map[string]string) [][]string {
	head := []string{}
	for _, k := range records.RecordColumns {
		head = append(head, translate(lang, recordHeaders[k]))
	}
	rows := [][]string{head}
	for _, rec := range list {
		rows = append(rows, []string{rec.ComputerName, rec.Serial, rec.Model, employees[rec.EmployeeID], windows[rec.EmployeeID],
			sites[rec.SiteID], rec.AssetTag, fmtDate(rec.Purchased), rec.Supplier, rec.Invoice, fmtDate(rec.WarrantyUntil), rec.Notes})
	}
	return rows
}

func (s *Server) employeesCSV(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	list, err := records.Employees(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	_, _, sites, err := s.recordNames(r, ses, c)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	csvSend(w, "employees.csv", csvWrite(employeeRows(s.language(w, r), list, sites)))
}

// employeeRows are the employees as their CSV has them, the headers in the language given.
func employeeRows(lang string, list []records.Employee, sites map[string]string) [][]string {
	head := []string{}
	for _, k := range records.EmployeeColumns {
		head = append(head, translate(lang, employeeHeaders[k]))
	}
	rows := [][]string{head}
	for _, e := range list {
		rows = append(rows, []string{e.Name, e.Email, e.Account, sites[e.SiteID], fmtDate(e.Joined), fmtDate(e.Left), e.Notes})
	}
	return rows
}

// columnOf is the key a column's name stands for: the key itself, or its message in any of the panel's languages.
func columnOf(headers map[string]string, name string) (string, bool) {
	name = strings.ToLower(strings.TrimSpace(name))
	for key, msg := range headers {
		if name == key {
			return key, true
		}
		for _, l := range languages {
			if strings.ToLower(translate(l, msg)) == name {
				return key, true
			}
		}
	}
	return "", false
}

// readImport reads a file of the form into rows: a key and an argument of a message when it can't be.
func readImport(r *http.Request, headers map[string]string) ([]records.Row, [32]byte, string, string) {
	var hash [32]byte
	f, _, err := r.FormFile("file")
	if err != nil {
		return nil, hash, "records.import.nofile", ""
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, MaxImportFile+1))
	if err != nil || len(raw) > MaxImportFile {
		return nil, hash, "records.import.nofile", ""
	}
	hash = sha256.Sum256(raw)
	raw = bytes.TrimPrefix(raw, []byte("\ufeff"))
	first, _, _ := bytes.Cut(raw, []byte("\n"))
	cr := csv.NewReader(bytes.NewReader(raw))
	if bytes.Count(first, []byte(";")) > bytes.Count(first, []byte(",")) { // a spreadsheet in a language that writes 1,5
		cr.Comma = ';'
	}
	cr.FieldsPerRecord = -1
	all, err := cr.ReadAll()
	if err != nil {
		return nil, hash, "records.import.notcsv", err.Error()
	}
	if len(all) < 2 {
		return nil, hash, "records.import.empty", ""
	}
	keys := make([]string, len(all[0]))
	seen := map[string]bool{}
	for i, name := range all[0] {
		if strings.TrimSpace(name) == "" {
			continue // a spreadsheet's column past the data (its cells left out)
		}
		k, ok := columnOf(headers, name)
		if !ok {
			return nil, hash, "records.import.column", name
		}
		if seen[k] {
			return nil, hash, "records.import.twice", name
		}
		seen[k], keys[i] = true, k
	}
	var rows []records.Row
	for n, cells := range all[1:] {
		line := n + 2
		if strings.TrimSpace(strings.Join(cells, "")) == "" {
			continue // an empty line, or a row of empty cells
		}
		if len(cells) != len(keys) {
			return nil, hash, "records.import.cells", strconv.Itoa(line)
		}
		row := records.Row{Line: line, Values: map[string]string{}}
		for i, v := range cells {
			if keys[i] == "" {
				continue
			}
			if len(v) > 1 && v[0] == '\'' && strings.ContainsRune("=+-@\t\r", rune(v[1])) { // csvSafe's quote
				v = v[1:]
			}
			row.Values[keys[i]] = v
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return nil, hash, "records.import.empty", ""
	}
	return rows, hash, "", ""
}

// importErrors are the rows' errors as the page says them.
func importErrors(lang string, errs []records.RowError) []string {
	var out []string
	for _, e := range errs {
		msg := ""
		switch {
		case e.Field != "":
			msg = translate(lang, "records.bad", translate(lang, "records.field."+e.Field))
		case errors.Is(e.Err, records.ErrTooManyRows):
			msg = translate(lang, "records.import.toomany")
		case errors.Is(e.Err, records.ErrNotFound):
			msg = translate(lang, "records.import.notfound")
		case e.Err != nil:
			key, _ := recordError(e.Err)
			msg = translate(lang, key)
		}
		out = append(out, translate(lang, "records.import.row", e.Line, msg))
	}
	return out
}

func (s *Server) importRecords(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.importFile(w, r, ses, "records")
}

func (s *Server) importEmployees(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.importFile(w, r, ses, "employees")
}

// importFile takes a file of records or of employees, and shows its page with what it did.
func (s *Server) importFile(w http.ResponseWriter, r *http.Request, ses auth.Session, kind string) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	headers, must := recordHeaders, "serial"
	if kind == "employees" {
		headers, must = employeeHeaders, ""
	}
	res := ImportResult{ForFile: kind}
	rows, hash, key, arg := readImport(r, headers)
	if key == "" && must != "" {
		if _, ok := rows[0].Values[must]; !ok {
			key = "records.import.noserial"
		}
	}
	if key != "" {
		res.Error, res.Arg = key, arg
		s.showImport(w, r, ses, c, kind, res)
		return
	}
	var done records.Imported
	var errs []records.RowError
	var err error
	if kind == "employees" {
		var admins []string
		if admins, err = s.adminAccountsOf(r, ses, c.ID); err == nil {
			done, errs, err = records.ImportEmployees(r.Context(), s.Store, ses.AccountID, c.ID, rows, admins, hash, s.Auth.Now())
		}
	} else {
		done, errs, err = records.ImportRecords(r.Context(), s.Store, ses.AccountID, c.ID, rows, hash, s.Auth.Now())
	}
	switch {
	case errors.Is(err, records.ErrImport):
		res.Error, res.Rows = "records.import.failed", importErrors(s.language(w, r), errs)
	case s.refusal(w, r, err):
		return
	default:
		http.Redirect(w, r, fmt.Sprintf("/c/%s/%s?imported=%d.%d.%d.%d", c.ID, kind, done.Added, done.Changed, done.Same, done.Sites),
			http.StatusSeeOther)
		return
	}
	s.showImport(w, r, ses, c, kind, res)
}

// showImport shows the page of the file's kind with the import's errors.
func (s *Server) showImport(w http.ResponseWriter, r *http.Request, ses auth.Session, c accounts.Company, kind string, res ImportResult) {
	if kind == "employees" {
		s.showEmployees(w, r, ses, &res)
	} else {
		s.showRecords(w, r, ses, &res)
	}
}

// importedOf reads the counts of an import from the page's address (?imported=added.changed.same.sites).
func importedOf(r *http.Request) *ImportResult {
	parts := strings.Split(r.URL.Query().Get("imported"), ".")
	if len(parts) != 4 {
		return nil
	}
	var n [4]int
	for i, p := range parts {
		v, err := strconv.Atoi(p)
		if err != nil || v < 0 {
			return nil
		}
		n[i] = v
	}
	return &ImportResult{Done: &records.Imported{Added: n[0], Changed: n[1], Same: n[2], Sites: n[3]}}
}

func (s *Server) takeRecord(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	id := r.PostForm.Get("record")
	err := records.Take(r.Context(), s.Store, ses.AccountID, c.ID, id, r.PostForm.Get("computer"), s.Auth.Now())
	if s.refusal(w, r, err) {
		return
	}
	if err != nil { // the computer has a record meanwhile
		http.Redirect(w, r, "/c/"+c.ID+"/records", http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/c/"+c.ID+"/record?id="+id+"&saved=1", http.StatusSeeOther)
}

// fmtDate is a date of a record or an employee as a file has it ("" for none).
func fmtDate(d *time.Time) string {
	if d == nil {
		return ""
	}
	return d.UTC().Format(time.DateOnly)
}

package web

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"html/template"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/zipaes"
)

// A company's export while its removal is announced (v1.3, requirement 26c; docs/server.md "Removing a company"): one
// ZIP of its data for its administrators, and its recovery keys in a ZIP of their own, encrypted with AES-256 under a
// password the server makes and shows once, kept nowhere (decided 2026-12-16).

// ExportPage is the data of the export's page.
type ExportPage struct {
	Company  accounts.Company
	Keys     int          // the recovery keys the server holds
	Password string       // the keys' archive's password, shown once
	Archive  template.URL // and the archive, as a data: address
	Name     string       // its file's name
	Exported int          // the keys in it
}

// The export's limits: the computers read at a time, and the inventory's columns in its CSV and a value's length
// (a computer's report is its own words; a spreadsheet's cell takes 32767 characters).
const (
	exportPage     = 100
	exportColumns  = 1000
	exportCellSize = 32000
)

// exportCompany is the company of an export's page: one of its administrators', its removal announced.
func (s *Server) exportCompany(w http.ResponseWriter, r *http.Request, ses auth.Session) (accounts.Company, bool) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return c, false
	}
	if c.Removal == nil {
		s.fail(w, r, http.StatusConflict, "error.notannounced")
		return c, false
	}
	return c, true
}

// exportError answers an error of the export's store.
func (s *Server) exportError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, accounts.ErrNotAnnounced):
		s.fail(w, r, http.StatusConflict, "error.notannounced")
	case errors.Is(err, accounts.ErrNotAdmin), errors.Is(err, chains.ErrNotAdmin), errors.Is(err, chains.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	default:
		s.internal(w, r, err)
	}
}

func (s *Server) exportPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.exportCompany(w, r, ses)
	if !ok {
		return
	}
	keys, err := inventory.BitLockerKeysOf(r.Context(), s.Store, ses.AccountID, c.ID, "")
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "export", &ses, Page{Data: ExportPage{Company: c, Keys: len(keys)}})
}

// exportKeys gives the company's recovery keys as a CSV in a ZIP encrypted with a password made now, shown on the
// page once with the archive (a data: address: neither is kept on the server). Each key counts as shown.
func (s *Server) exportKeys(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.exportCompany(w, r, ses)
	if !ok {
		return
	}
	now := s.Auth.Now().UTC()
	keys, err := inventory.ExportBitLockerKeys(r.Context(), s.Store, ses.AccountID, c.ID, now)
	if err != nil {
		s.exportError(w, r, err)
		return
	}
	lang := s.language(w, r)
	rows := [][]string{{translate(lang, "company.computer"), "ID", translate(lang, "keys.drive"), translate(lang, "keys.id"),
		translate(lang, "export.keys.password"), translate(lang, "keys.given")}}
	for _, k := range keys {
		rows = append(rows, []string{k.ComputerName, k.Computer, k.Drive, k.Protector, k.Password, k.GivenAt.UTC().Format(time.RFC3339)})
	}
	name := "wmanager-recovery-keys-" + now.Format(time.DateOnly)
	password := rand.Text()
	var b bytes.Buffer
	if err := zipaes.Write(&b, name+".csv", csvWrite(rows), password, now); err != nil {
		s.internal(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusOK, "export", &ses, Page{Data: ExportPage{Company: c, Keys: len(keys), Password: password,
		Archive: template.URL("data:application/zip;base64," + base64.StdEncoding.EncodeToString(b.Bytes())),
		Name:    name + ".zip", Exported: len(keys)}})
}

// The export's JSON: as the API gives them (docs/api.md), a record with its holders.
type (
	exportRecord struct {
		ID            string         `json:"id"`
		Computer      string         `json:"computer,omitzero"`
		ComputerName  string         `json:"computer_name,omitzero"`
		Serial        string         `json:"serial"`
		Model         string         `json:"model"`
		Employee      string         `json:"employee,omitzero"`
		Site          string         `json:"site,omitzero"`
		AssetTag      string         `json:"asset_tag"`
		PurchasedOn   *time.Time     `json:"purchased_on"`
		Supplier      string         `json:"supplier"`
		Invoice       string         `json:"invoice"`
		WarrantyUntil *time.Time     `json:"warranty_until"`
		Notes         string         `json:"notes"`
		SetAt         time.Time      `json:"set_at"`
		Holders       []exportHolder `json:"holders"`
	}
	exportHolder struct {
		Employee string     `json:"employee"`
		Name     string     `json:"name"`
		Since    time.Time  `json:"since"`
		Until    *time.Time `json:"until"`
	}
	exportEmployee struct {
		ID       string     `json:"id"`
		Name     string     `json:"name"`
		Email    string     `json:"email"`
		Account  string     `json:"account"`
		Site     string     `json:"site,omitzero"`
		JoinedOn *time.Time `json:"joined_on"`
		LeftOn   *time.Time `json:"left_on"`
		Notes    string     `json:"notes"`
	}
	exportSite struct {
		ID    string `json:"id"`
		Name  string `json:"name"`
		Notes string `json:"notes"`
	}
	exportComputer struct {
		Computer    string         `json:"computer"`
		Name        string         `json:"name"`
		EnrolledAt  time.Time      `json:"enrolled_at"`
		LastContact *time.Time     `json:"last_contact"`
		FirstAt     *time.Time     `json:"first_at"`
		ReportedAt  *time.Time     `json:"reported_at"`
		Inventory   jsontext.Value `json:"inventory"`
		Now         jsontext.Value `json:"now"`
		Errors      jsontext.Value `json:"errors"`
		Changes     []exportChange `json:"changes"`
	}
	exportChange struct {
		At   time.Time      `json:"at"`
		Path []string       `json:"path"`
		Kind string         `json:"kind"`
		Old  jsontext.Value `json:"old"`
		New  jsontext.Value `json:"new"`
	}
)

// orNull is a JSON value, null for none.
func orNull(v jsontext.Value) jsontext.Value {
	if len(v) == 0 {
		return jsontext.Value("null")
	}
	return v
}

// exportZip gives the company's data as one ZIP: its audit log (audit.jsonl, checkable as the audit log's own
// export), its computers with their inventories (inventory.json, all; inventory.csv, a line each), and the hardware
// records (records, employees and sites, as CSV the panel imports back, and as JSON, the records with their holders).
// The export is written to the audit log before anything is read, so the file's chain ends with it.
func (s *Server) exportZip(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.exportCompany(w, r, ses)
	if !ok {
		return
	}
	ctx := r.Context()
	lang := s.language(w, r)
	// The export in the audit log first: the file's chain ends with it
	if err := accounts.Exported(ctx, s.Store, ses.AccountID, c.ID); err != nil {
		s.exportError(w, r, err)
		return
	}
	// What fits in memory then, so a failure is still a page
	recs, anchor, err := audit.ReadUnchecked(ctx, s.Store, store.Who{Account: ses.AccountID}, audit.CompanyChain(c.ID))
	var list []records.Record
	var employees []records.Employee
	var sites []records.Site
	if err == nil {
		list, err = records.List(ctx, s.Store, ses.AccountID, c.ID, nil)
	}
	if err == nil {
		employees, err = records.Employees(ctx, s.Store, ses.AccountID, c.ID)
	}
	if err == nil {
		sites, err = records.Sites(ctx, s.Store, ses.AccountID, c.ID)
	}
	holders := map[string][]records.Holder{}
	for _, rec := range list {
		if err != nil {
			break
		}
		holders[rec.ID], err = records.HoldersOf(ctx, s.Store, ses.AccountID, c.ID, rec.ID)
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	names, windows, siteNames := map[string]string{}, map[string]string{}, map[string]string{}
	for _, e := range employees {
		names[e.ID], windows[e.ID] = e.Name, e.Account
	}
	for _, st := range sites {
		siteNames[st.ID] = st.Name
	}

	now := s.Auth.Now().UTC()
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="wmanager-export-`+now.Format(time.DateOnly)+`.zip"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	z := zip.NewWriter(w)
	file := func(name string) (io.Writer, error) {
		return z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: now})
	}
	put := func(name string, body []byte) error {
		f, err := file(name)
		if err == nil {
			_, err = f.Write(body)
		}
		return err
	}
	putJSON := func(name string, v any) error {
		body, err := json.Marshal(v, json.Deterministic(true))
		if err == nil {
			err = put(name, append(body, '\n'))
		}
		return err
	}
	err = func() error {
		var b bytes.Buffer
		if err := audit.ExportJSON(&b, anchor, recs); err != nil {
			return err
		}
		if err := put("audit.jsonl", b.Bytes()); err != nil {
			return err
		}
		outRecords := []exportRecord{}
		for _, rec := range list {
			o := exportRecord{ID: rec.ID, Computer: rec.ComputerID, ComputerName: rec.ComputerName, Serial: rec.Serial, Model: rec.Model,
				Employee: rec.EmployeeID, Site: rec.SiteID, AssetTag: rec.AssetTag, PurchasedOn: rec.Purchased, Supplier: rec.Supplier,
				Invoice: rec.Invoice, WarrantyUntil: rec.WarrantyUntil, Notes: rec.Notes, SetAt: rec.SetAt, Holders: []exportHolder{}}
			for _, h := range holders[rec.ID] {
				o.Holders = append(o.Holders, exportHolder{Employee: h.EmployeeID, Name: h.Name, Since: h.Since, Until: h.Until})
			}
			outRecords = append(outRecords, o)
		}
		outEmployees := []exportEmployee{}
		for _, e := range employees {
			outEmployees = append(outEmployees, exportEmployee{ID: e.ID, Name: e.Name, Email: e.Email, Account: e.Account, Site: e.SiteID,
				JoinedOn: e.Joined, LeftOn: e.Left, Notes: e.Notes})
		}
		outSites, siteRows := []exportSite{}, [][]string{{translate(lang, "records.site"), translate(lang, "records.notes")}}
		for _, st := range sites {
			outSites = append(outSites, exportSite{ID: st.ID, Name: st.Name, Notes: st.Notes})
			siteRows = append(siteRows, []string{st.Name, st.Notes})
		}
		for _, f := range []struct {
			name string
			body []byte
		}{
			{"records.csv", csvWrite(recordRows(lang, list, names, windows, siteNames))},
			{"employees.csv", csvWrite(employeeRows(lang, employees, siteNames))},
			{"sites.csv", csvWrite(siteRows)},
		} {
			if err := put(f.name, f.body); err != nil {
				return err
			}
		}
		for _, f := range []struct {
			name string
			v    any
		}{{"records.json", outRecords}, {"employees.json", outEmployees}, {"sites.json", outSites}} {
			if err := putJSON(f.name, f.v); err != nil {
				return err
			}
		}
		return s.exportInventory(r, ses, c, file)
	}()
	if err == nil {
		err = z.Close()
	}
	if err != nil {
		// (the answer begun: the archive is cut short, which its reader says)
		s.Log.Error("the company's export", "company", c.ID, "err", err)
	}
}

// exportInventory writes the company's computers with their inventories, a page of them at a time: inventory.json
// (each as it reported, with the changes the server keeps) and inventory.csv (a line each, its inventory's values by
// their paths, a list of values joined with "; ", lists of objects only in the JSON).
func (s *Server) exportInventory(r *http.Request, ses auth.Session, c accounts.Company, file func(string) (io.Writer, error)) error {
	f, err := file("inventory.json")
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, "["); err != nil {
		return err
	}
	type flat struct {
		head   []string
		values map[string]string
	}
	var rows []flat
	columns := map[string]bool{}
	after, first := "", true
	for {
		page, err := inventory.ExportComputers(r.Context(), s.Store, ses.AccountID, c.ID, after, exportPage)
		if err != nil {
			return err
		}
		for _, pc := range page {
			o := exportComputer{Computer: pc.Computer, Name: pc.Name, EnrolledAt: pc.EnrolledAt, LastContact: pc.LastContact,
				FirstAt: pc.FirstAt, ReportedAt: pc.ReportedAt, Inventory: orNull(pc.Inventory), Now: orNull(pc.Now),
				Errors: orNull(pc.Errors), Changes: []exportChange{}}
			for _, ch := range pc.Changes {
				o.Changes = append(o.Changes, exportChange{At: ch.At, Path: ch.Path, Kind: ch.Kind, Old: orNull(ch.Old), New: orNull(ch.New)})
			}
			body, err := json.Marshal(o, json.Deterministic(true))
			if err != nil {
				return err
			}
			sep := ",\n"
			if first {
				sep, first = "\n", false
			}
			if _, err := io.WriteString(f, sep); err != nil {
				return err
			}
			if _, err := f.Write(body); err != nil {
				return err
			}
			row := flat{head: []string{pc.Computer, pc.Name, stamp(&pc.EnrolledAt), stamp(pc.LastContact), stamp(pc.ReportedAt)},
				values: map[string]string{}}
			var v any
			if len(pc.Inventory) > 0 && json.Unmarshal(pc.Inventory, &v) == nil {
				flatten("", v, row.values)
				for _, k := range slices.Sorted(maps.Keys(row.values)) {
					if !columns[k] && len(columns) >= exportColumns {
						delete(row.values, k)
						continue
					}
					columns[k] = true
				}
			}
			rows = append(rows, row)
		}
		if len(page) < exportPage {
			break
		}
		after = page[len(page)-1].Computer
	}
	if _, err := io.WriteString(f, "\n]\n"); err != nil {
		return err
	}
	keys := slices.Sorted(maps.Keys(columns))
	table := [][]string{append([]string{"computer", "name", "enrolled_at", "last_contact", "reported_at"}, keys...)}
	for _, row := range rows {
		line := row.head
		for _, k := range keys {
			line = append(line, row.values[k])
		}
		table = append(table, line)
	}
	f, err = file("inventory.csv")
	if err != nil {
		return err
	}
	_, err = f.Write(csvWrite(table))
	return err
}

// stamp is a time in a CSV: RFC 3339 in UTC, "" for none.
func stamp(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// flatten puts a JSON value's scalars by their dotted paths: a list of scalars joined with "; ", one with an object
// or a list left out; each value cut to a spreadsheet's cell.
func flatten(path string, v any, out map[string]string) {
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			p := k
			if path != "" {
				p = path + "." + k
			}
			flatten(p, e, out)
		}
	case []any:
		parts := make([]string, 0, len(x))
		for _, e := range x {
			switch e.(type) {
			case map[string]any, []any:
				return
			}
			parts = append(parts, scalar(e))
		}
		out[path] = cell(strings.Join(parts, "; "))
	default:
		if path != "" {
			out[path] = cell(scalar(x))
		}
	}
}

// scalar is a JSON scalar as text.
func scalar(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case bool:
		return strconv.FormatBool(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// cell cuts a value to what a spreadsheet's cell takes, on a character's boundary.
func cell(s string) string {
	if len(s) <= exportCellSize {
		return s
	}
	s = s[:exportCellSize]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

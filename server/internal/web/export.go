package web

import (
	"archive/zip"
	"bytes"
	"cmp"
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

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/inventory"
	nets "github.com/lechup/wmanager/server/internal/networks"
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
	BIOS     int          // the equipment's records holding a BIOS password (v1.4, part 33c-3)
	Password string       // the keys' archive's password, shown once
	Archive  template.URL // and the archive, as a data: address
	Name     string       // its file's name
	Exported int          // the keys in it
	// ExportedBIOS is the BIOS passwords in it, in a file of their own
	ExportedBIOS int
}

// The export's limits: the computers, a computer's changes and the audit log's entries read at a time (the entries
// as many as the audit log's own export reads), the time to write each part, the inventory's columns in its CSV and
// a value's length (a computer's report is its own words; a spreadsheet's cell takes 32767 characters).
var (
	exportComputers = 100
	exportChanges   = 5000
	exportAudit     = 1000
)

const (
	exportWrite    = 2 * time.Minute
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
	case errors.Is(err, accounts.ErrClosed): // (closed since the page passed auth.Opens)
		s.fail(w, r, http.StatusGone, "error.companyclosed")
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
	bios, err := records.BIOSPasswordsHeld(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "export", &ses, Page{Data: ExportPage{Company: c, Keys: len(keys), BIOS: bios}})
}

// exportKeys gives the company's recovery keys as a CSV in a ZIP encrypted with a password made now, shown on the
// page once with the archive (a data: address: neither is kept on the server), with its equipment's BIOS passwords in
// a CSV of their own (v1.4, part 33c-3; decided 2026-12-19). Each key and password counts as shown.
func (s *Server) exportKeys(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.exportCompany(w, r, ses)
	if !ok {
		return
	}
	now := s.Auth.Now().UTC()
	var bios []records.ExportedBIOSPassword
	keys, err := inventory.ExportBitLockerKeys(r.Context(), s.Store, ses.AccountID, c.ID, now, func(tx pgx.Tx) error {
		var err error
		bios, err = records.ExportBIOSPasswordsTx(r.Context(), tx, ses.AccountID, c.ID, now)
		return err
	})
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
	files := []zipaes.File{{Name: name + ".csv", Data: csvWrite(rows)}}
	if len(bios) > 0 {
		rows := [][]string{{translate(lang, "records.serial"), translate(lang, "records.model"), translate(lang, "company.computer"), "ID",
			translate(lang, "export.bios.which"), translate(lang, "biospw.id"), translate(lang, "export.bios.password"),
			translate(lang, "biospw.since")}}
		for _, e := range bios {
			rows = append(rows, []string{e.Serial, e.Model, e.ComputerName, e.ComputerID, translate(lang, "biospw."+e.Which), e.ID,
				e.Password, e.Since.UTC().Format(time.RFC3339)})
		}
		files = append(files, zipaes.File{Name: "wmanager-bios-passwords-" + now.Format(time.DateOnly) + ".csv", Data: csvWrite(rows)})
	}
	password := rand.Text()
	var b bytes.Buffer
	if err := zipaes.WriteFiles(&b, files, password, now); err != nil {
		s.internal(w, r, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	s.render(w, r, http.StatusOK, "export", &ses, Page{Data: ExportPage{Company: c, Keys: len(keys), Password: password,
		Archive: template.URL("data:application/zip;base64," + base64.StdEncoding.EncodeToString(b.Bytes())),
		Name:    name + ".zip", Exported: len(keys), ExportedBIOS: len(bios)}})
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
	exportNetwork struct {
		ID         string              `json:"id"`
		Subnet     string              `json:"subnet"`
		GatewayMAC string              `json:"gateway_mac"`
		Name       string              `json:"name"`
		Site       string              `json:"site,omitzero"`
		FirstSeen  time.Time           `json:"first_seen"`
		LastSeen   time.Time           `json:"last_seen"`
		Computers  []exportNetworkSeen `json:"computers"`
		Devices    []exportDevice      `json:"devices"`
		Random     []exportRandomDay   `json:"random_addresses"`
		Watched    []exportWatched     `json:"watched_devices"`
		// the addresses the server saw its computers from (v1.4, part 38c-2)
		Addresses []exportSeenFrom `json:"seen_from"`
	}
	exportSeenFrom struct {
		Address   string    `json:"address"`
		FirstSeen time.Time `json:"first_seen"`
		LastSeen  time.Time `json:"last_seen"`
	}
	// a line of link-checks.jsonl (v1.4, part 38c-2)
	exportLinkCheck struct {
		Network   string    `json:"network"`
		At        time.Time `json:"at"`
		Computer  string    `json:"computer,omitzero"`
		Target    string    `json:"target"`
		Hop       string    `json:"hop,omitzero"`
		Sent      int       `json:"sent"`
		Answered  int       `json:"answered"`
		RTT       *int      `json:"rtt_ms,omitzero"`
		RTTMax    *int      `json:"rtt_max_ms,omitzero"`
		DNS       string    `json:"dns"`
		DNSTime   *int      `json:"dns_ms,omitzero"`
		Request   string    `json:"request"`
		RequestMs *int      `json:"request_ms,omitzero"`
	}
	exportWatched struct {
		ID      string    `json:"id"`
		Name    string    `json:"name"`
		Address string    `json:"address"`
		MAC     string    `json:"mac,omitzero"`
		AddedAt time.Time `json:"added_at"`
		// its SNMP secret's name, its newest try and newest read (v1.4, part 38b-2)
		SNMP       string               `json:"snmp,omitzero"`
		SNMPAt     time.Time            `json:"snmp_at,omitzero"`
		SNMPError  string               `json:"snmp_error,omitzero"`
		SNMPRead   *agentproto.SNMPRead `json:"snmp_read,omitzero"`
		SNMPReadAt time.Time            `json:"snmp_read_at,omitzero"`
	}
	// a line of device-checks.jsonl
	exportCheck struct {
		Network  string    `json:"network"`
		Device   string    `json:"device"`
		At       time.Time `json:"at"`
		Computer string    `json:"computer,omitzero"`
		Answered bool      `json:"answered"`
		RTT      *int      `json:"rtt_ms,omitzero"`
		MAC      string    `json:"mac,omitzero"`
		Random   bool      `json:"random_mac,omitzero"`
		Up       bool      `json:"up"`
	}
	// a line of link-outages.jsonl (v1.4, part 38c-2b)
	exportOutage struct {
		Network  string    `json:"network"`
		Began    time.Time `json:"began"`
		Ended    time.Time `json:"ended"`
		Back     time.Time `json:"back"`
		Fails    int       `json:"fails"`
		Computer string    `json:"computer,omitzero"`
		Verdict  string    `json:"verdict,omitzero"`
	}
	exportDevice struct {
		MAC       string                 `json:"mac"`
		IPv4      []string               `json:"ipv4"`
		Names     []agentproto.FoundName `json:"names"`
		Ports     []int                  `json:"ports"`
		Maker     string                 `json:"upnp_maker,omitzero"`
		Model     string                 `json:"upnp_model,omitzero"`
		FirstSeen time.Time              `json:"first_seen"`
		LastSeen  time.Time              `json:"last_seen"`
		Known     *exportKnown           `json:"known,omitzero"`
	}
	exportKnown struct {
		Name  string `json:"name"`
		Notes string `json:"notes"`
	}
	exportRandomDay struct {
		Day    string `json:"day"`
		Random int    `json:"random"`
	}
	exportNetworkSeen struct {
		Computer  string    `json:"computer"`
		Name      string    `json:"name"`
		Kind      string    `json:"kind"`
		SSID      string    `json:"ssid,omitzero"`
		FirstSeen time.Time `json:"first_seen"`
		LastSeen  time.Time `json:"last_seen"`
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
	}
	exportChange struct {
		Computer string         `json:"computer"`
		At       time.Time      `json:"at"`
		Path     []string       `json:"path"`
		Kind     string         `json:"kind"`
		Old      jsontext.Value `json:"old"`
		New      jsontext.Value `json:"new"`
	}
)

// orNull is a JSON value, null for none.
func orNull(v jsontext.Value) jsontext.Value {
	if len(v) == 0 {
		return jsontext.Value("null")
	}
	return v
}

// exportZip gives the company's data as one ZIP: its audit log (audit.jsonl, checkable as the audit log's own export),
// its computers with their inventories (inventory.json, all; inventory.csv, a line each; and inventory-changes.jsonl,
// the changes kept), the hardware records (records, employees and sites, as CSV the panel imports back, and as JSON,
// the records with their holders), and the networks (networks.json, with their devices and watched devices and their
// newest SNMP reads, and the addresses they were seen from; device-checks.jsonl, the watched devices' checks kept;
// link-checks.jsonl, their links' measurements; link-outages.jsonl, the outages their computers told). A form's (POST:
// the export is written to the audit log, first, so the file's chain ends with it). What fits in memory is read before
// the answer begins, so its failure is still a page; the audit log, which grows without bound, and the rest are read
// and written a page at a time (the audit log as of its newest entry when the answer began); a failure after the
// answer began breaks the connection off, so the browser doesn't keep a ZIP cut short as whole. The time to write is
// extended as it goes (the server's own limit is for its pages).
func (s *Server) exportZip(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.exportCompany(w, r, ses)
	if !ok {
		return
	}
	ctx := r.Context()
	lang := s.language(w, r)
	if err := accounts.Exported(ctx, s.Store, ses.AccountID, c.ID); err != nil {
		s.exportError(w, r, err)
		return
	}
	var employees []records.Employee
	var sites []records.Site
	var holders map[string][]records.Holder
	var netList []nets.Network
	list, err := records.List(ctx, s.Store, ses.AccountID, c.ID, nil)
	if err == nil {
		employees, err = records.Employees(ctx, s.Store, ses.AccountID, c.ID)
	}
	if err == nil {
		sites, err = records.Sites(ctx, s.Store, ses.AccountID, c.ID)
	}
	if err == nil {
		holders, err = records.AllHolders(ctx, s.Store, ses.AccountID, c.ID)
	}
	if err == nil {
		netList, err = nets.All(ctx, s.Store, ses.AccountID, c.ID)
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
	outNetworks := []exportNetwork{}
	for _, n := range netList {
		o := exportNetwork{ID: n.ID, Subnet: n.Subnet, GatewayMAC: n.GatewayMAC, Name: n.Name, Site: n.SiteID, FirstSeen: n.FirstSeen,
			LastSeen: n.LastSeen, Computers: []exportNetworkSeen{}, Devices: []exportDevice{}, Random: []exportRandomDay{},
			Watched: []exportWatched{}, Addresses: []exportSeenFrom{}}
		for _, x := range n.Seen {
			o.Computers = append(o.Computers, exportNetworkSeen{Computer: x.Computer, Name: x.Name, Kind: x.Kind, SSID: x.SSID,
				FirstSeen: x.FirstSeen, LastSeen: x.LastSeen})
		}
		for _, d := range n.Devices {
			x := exportDevice{MAC: d.MAC, IPv4: d.IPv4, Names: d.Names, Ports: d.Ports, Maker: d.Maker, Model: d.Model,
				FirstSeen: d.FirstSeen, LastSeen: d.LastSeen}
			if d.Known {
				x.Known = &exportKnown{d.KnownName, d.KnownNote}
			}
			o.Devices = append(o.Devices, x)
		}
		for _, d := range n.Random {
			o.Random = append(o.Random, exportRandomDay{d.Day.Format(time.DateOnly), d.Random})
		}
		for _, w := range n.WatchedAll {
			o.Watched = append(o.Watched, exportWatched{ID: w.ID, Name: w.Name, Address: w.Address, MAC: w.MAC, AddedAt: w.AddedAt,
				SNMP: w.SNMP, SNMPAt: w.SNMPAt, SNMPError: w.SNMPError, SNMPRead: w.SNMPRead, SNMPReadAt: w.SNMPReadAt})
		}
		for _, a := range n.AddressesAll {
			o.Addresses = append(o.Addresses, exportSeenFrom{a.Address, a.FirstSeen, a.LastSeen})
		}
		outNetworks = append(outNetworks, o)
	}
	small := []struct {
		name string
		body []byte
	}{
		{"records.csv", csvWrite(recordRows(lang, list, names, windows, siteNames))},
		{"employees.csv", csvWrite(employeeRows(lang, employees, siteNames))},
		{"sites.csv", csvWrite(siteRows)},
	}
	for _, f := range []struct {
		name string
		v    any
	}{{"records.json", outRecords}, {"employees.json", outEmployees}, {"sites.json", outSites}, {"networks.json", outNetworks}} {
		body, err := json.Marshal(f.v, json.Deterministic(true))
		if err != nil {
			s.internal(w, r, err)
			return
		}
		small = append(small, struct {
			name string
			body []byte
		}{f.name, append(body, '\n')})
	}

	now := s.Auth.Now().UTC()
	rc := http.NewResponseController(w)
	more := func() { // the read deadline too: met, it would end the request's context, and the export's reads with it
		rc.SetWriteDeadline(time.Now().Add(exportWrite))
		rc.SetReadDeadline(time.Now().Add(exportWrite))
	}
	more()
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", `attachment; filename="wmanager-export-`+now.Format(time.DateOnly)+`.zip"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	z := zip.NewWriter(w)
	file := func(name string) (io.Writer, error) {
		more()
		return z.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Deflate, Modified: now})
	}
	err = func() error {
		// As the audit log's own export (audit.ExportJSON), an entry at a time, read a page at a time: none of it
		// held, nor a transaction while it is written
		out, err := file("audit.jsonl")
		if err != nil {
			return err
		}
		n := 0
		if err := audit.EachUnchecked(ctx, s.Store, store.Who{Account: ses.AccountID}, audit.CompanyChain(c.ID), exportAudit,
			func(a *audit.Anchor) error { return audit.ExportJSON(out, a, nil) },
			func(e audit.Record) error {
				if n++; n%exportAudit == 0 {
					more()
				}
				return audit.ExportJSON(out, nil, []audit.Record{e})
			}); err != nil {
			return err
		}
		for _, f := range small {
			out, err := file(f.name)
			if err == nil {
				_, err = out.Write(f.body)
			}
			if err != nil {
				return err
			}
		}
		if err := s.exportInventory(r, ses, c, file, more); err != nil {
			return err
		}
		if err := s.exportChecks(r, ses, c, outNetworks, file, more); err != nil {
			return err
		}
		return s.exportLinks(r, ses, c, outNetworks, file, more)
	}()
	if err == nil {
		err = z.Close()
	}
	if err != nil {
		s.Log.Error("the company's export", "company", c.ID, "err", err)
		panic(http.ErrAbortHandler) // (the connection broken off: not a ZIP cut short that looks whole)
	}
}

// The inventory's sections keyed by names a computer gives (its programs, certificates, accounts, BitLocker's
// protectors by id, its disks by name; docs/agent.md "The inventory"), by their paths' parts, * any one: in
// inventory.json, not in inventory.csv, where each name would be columns of its own.
var exportByName = [][]string{{"programs"}, {"user_programs"}, {"certificates"}, {"packages"}, {"local_accounts"},
	{"defender", "antivirus"}, {"bitlocker", "*", "protectors"}, {"physical_disks"}}

// exportInventory writes the company's computers with their inventories, a page of them at a time: inventory.json
// (each as it reported), inventory.csv (a line each, its inventory's values by their paths, a list of values joined
// with "; ", lists of objects and the sections by name only in the JSON; the columns most computers have when there
// are too many) and inventory-changes.jsonl (each change the server keeps, a computer after another).
func (s *Server) exportInventory(r *http.Request, ses auth.Session, c accounts.Company, file func(string) (io.Writer, error), more func()) error {
	f, err := file("inventory.json")
	if err != nil {
		return err
	}
	if _, err := io.WriteString(f, "["); err != nil {
		return err
	}
	var ids []string
	var rows []exportRow
	after, first := "", true
	for {
		more()
		page, err := inventory.ExportComputers(r.Context(), s.Store, ses.AccountID, c.ID, after, exportComputers)
		if err != nil {
			return err
		}
		for _, pc := range page {
			o := exportComputer{Computer: pc.Computer, Name: pc.Name, EnrolledAt: pc.EnrolledAt, LastContact: pc.LastContact,
				FirstAt: pc.FirstAt, ReportedAt: pc.ReportedAt, Inventory: orNull(pc.Inventory), Now: orNull(pc.Now),
				Errors: orNull(pc.Errors)}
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
			row := exportRow{head: []string{pc.Computer, pc.Name, stamp(&pc.EnrolledAt), stamp(pc.LastContact), stamp(pc.ReportedAt)},
				values: map[string]string{}}
			var v any
			if len(pc.Inventory) > 0 && json.Unmarshal(pc.Inventory, &v) == nil {
				flatten(nil, v, row.values)
			}
			rows = append(rows, row)
			ids = append(ids, pc.Computer)
		}
		if len(page) < exportComputers {
			break
		}
		after = page[len(page)-1].Computer
	}
	if _, err := io.WriteString(f, "\n]\n"); err != nil {
		return err
	}
	if f, err = file("inventory.csv"); err != nil {
		return err
	}
	if _, err := f.Write(csvWrite(inventoryTable(rows, exportColumns))); err != nil {
		return err
	}
	if f, err = file("inventory-changes.jsonl"); err != nil {
		return err
	}
	for _, id := range ids {
		var after int64
		for {
			more()
			page, err := inventory.ExportChanges(r.Context(), s.Store, ses.AccountID, c.ID, id, after, exportChanges)
			if err != nil {
				return err
			}
			for _, ch := range page {
				body, err := json.Marshal(exportChange{Computer: ch.Computer, At: ch.At, Path: ch.Path, Kind: ch.Kind,
					Old: orNull(ch.Old), New: orNull(ch.New)}, json.Deterministic(true))
				if err != nil {
					return err
				}
				if _, err := f.Write(append(body, '\n')); err != nil {
					return err
				}
			}
			if len(page) < exportChanges {
				break
			}
			after = page[len(page)-1].ID
		}
	}
	return nil
}

// exportChecks writes the checks of the networks' watched devices, a page at a time: device-checks.jsonl, a device
// after another (v1.4, part 38a-2: a network's hundred devices checked every 5 minutes make tens of thousands a day).
func (s *Server) exportChecks(r *http.Request, ses auth.Session, c accounts.Company, networks []exportNetwork,
	file func(string) (io.Writer, error), more func()) error {
	f, err := file("device-checks.jsonl")
	if err != nil {
		return err
	}
	for _, n := range networks {
		for _, d := range n.Watched {
			var after time.Time
			for {
				more()
				page, err := nets.ExportChecks(r.Context(), s.Store, ses.AccountID, c.ID, d.ID, after, exportChanges)
				if err != nil {
					return err
				}
				for _, ch := range page {
					line := exportCheck{Network: n.ID, Device: d.ID, At: ch.At, Computer: ch.Computer, Answered: ch.Answered,
						MAC: ch.MAC, Random: ch.Random, Up: ch.Up}
					if ch.Answered {
						line.RTT = &ch.RTT
					}
					body, err := json.Marshal(line, json.Deterministic(true))
					if err != nil {
						return err
					}
					if _, err := f.Write(append(body, '\n')); err != nil {
						return err
					}
				}
				if len(page) < exportChanges {
					break
				}
				after = page[len(page)-1].At
			}
		}
	}
	return nil
}

// exportLinks writes the measurements of the networks' links, a page at a time: link-checks.jsonl, a network after
// another (v1.4, part 38c-2); then the outages their computers told, link-outages.jsonl (part 38c-2b).
func (s *Server) exportLinks(r *http.Request, ses auth.Session, c accounts.Company, networks []exportNetwork,
	file func(string) (io.Writer, error), more func()) error {
	f, err := file("link-checks.jsonl")
	if err != nil {
		return err
	}
	some := func(v int) *int {
		if v < 0 {
			return nil
		}
		return &v
	}
	for _, n := range networks {
		var after time.Time
		for {
			more()
			page, err := nets.ExportLinkChecks(r.Context(), s.Store, ses.AccountID, c.ID, n.ID, after, exportChanges)
			if err != nil {
				return err
			}
			for _, l := range page {
				line := exportLinkCheck{Network: n.ID, At: l.At, Computer: l.Computer, Target: l.Target, Hop: l.Hop, Sent: l.Sent,
					Answered: l.Answered, RTT: some(l.RTT), RTTMax: some(l.RTTMax), DNS: l.DNS, DNSTime: some(l.DNSTime),
					Request: l.Request, RequestMs: some(l.RequestTime)}
				body, err := json.Marshal(line, json.Deterministic(true))
				if err != nil {
					return err
				}
				if _, err := f.Write(append(body, '\n')); err != nil {
					return err
				}
			}
			if len(page) < exportChanges {
				break
			}
			after = page[len(page)-1].At
		}
	}
	// The outages their computers told (part 38c-2b)
	f, err = file("link-outages.jsonl")
	if err != nil {
		return err
	}
	for _, n := range networks {
		var after int64
		for {
			more()
			page, err := nets.ExportOutages(r.Context(), s.Store, ses.AccountID, c.ID, n.ID, after, exportChanges)
			if err != nil {
				return err
			}
			for _, o := range page {
				body, err := json.Marshal(exportOutage{Network: n.ID, Began: o.Began, Ended: o.Ended, Back: o.Back, Fails: o.Fails, Computer: o.Computer,
					Verdict: o.Verdict}, json.Deterministic(true))
				if err != nil {
					return err
				}
				if _, err := f.Write(append(body, '\n')); err != nil {
					return err
				}
			}
			if len(page) < exportChanges {
				break
			}
			after = page[len(page)-1].ID
		}
	}
	return nil
}

// exportRow is a computer's line of inventory.csv: its own columns, and its inventory's values by path.
type exportRow struct {
	head   []string
	values map[string]string
}

// inventoryTable is inventory.csv: the computers' own columns, then the paths most computers have values at, at most
// n of them (the same count by name), in their names' order.
func inventoryTable(rows []exportRow, n int) [][]string {
	count := map[string]int{}
	for _, row := range rows {
		for k := range row.values {
			count[k]++
		}
	}
	keys := slices.SortedFunc(maps.Keys(count), func(a, b string) int {
		return cmp.Or(cmp.Compare(count[b], count[a]), cmp.Compare(a, b))
	})
	keys = keys[:min(n, len(keys))]
	slices.Sort(keys)
	table := [][]string{append([]string{"computer", "name", "enrolled_at", "last_contact", "reported_at"}, keys...)}
	for _, row := range rows {
		line := slices.Clone(row.head)
		for _, k := range keys {
			line = append(line, row.values[k])
		}
		table = append(table, line)
	}
	return table
}

// stamp is a time in a CSV: RFC 3339 in UTC, "" for none.
func stamp(t *time.Time) string {
	if t == nil || t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// flatten puts a JSON value's scalars by their dotted paths: a list of scalars joined with "; ", one with an object
// or a list left out, as are the sections by name (exportByName); each value cut to a spreadsheet's cell.
func flatten(path []string, v any, out map[string]string) {
	if byName(path) {
		return
	}
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			flatten(append(slices.Clip(path), k), e, out)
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
		out[strings.Join(path, ".")] = cell(strings.Join(parts, "; "))
	default:
		if len(path) > 0 {
			out[strings.Join(path, ".")] = cell(scalar(x))
		}
	}
}

// byName says whether a path is one of the sections by name.
func byName(path []string) bool {
	for _, by := range exportByName {
		if len(by) != len(path) {
			continue
		}
		match := true
		for i := range by {
			if by[i] != "*" && by[i] != path[i] {
				match = false
				break
			}
		}
		if match {
			return true
		}
	}
	return false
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

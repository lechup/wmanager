package web

import (
	"math"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/internal/agentproto"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/events"
	"github.com/lechup/wmanager/server/internal/inventory"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/statements"
)

// The inventory in the panel (requirement 12, docs/agent.md "The inventory"): a computer's page, with its newest
// report, when each value last changed, and its newest changes. What the computer says of itself: a hacked computer
// can show false values of its own.

// The report's sections in the order the page shows them; any other after them, by name.
var invSections = []string{"system", "bios", "last_user", "local_admins", "local_accounts", "security", "bitlocker", "defender", "updates",
	"disks", "physical_disks", "battery", "activation", "certificates", "programs", "user_programs", "packages", "wireguard"}

// ComputerPage is a computer's page.
type ComputerPage struct {
	Company  accounts.Company
	Computer computers.Computer
	Report   *inventory.Report // nil before its first
	Health   []inventory.Issue // what its newest report says is wrong (requirement 37)
	// Updates are the Windows updates waiting (requirement 15), those wmanager installs first; UpdatesSearched is when
	// Windows last searched ("" unknown)
	Updates         []inventory.WaitingUpdate
	UpdatesSearched string
	UpdatesKnown    bool           // the report tells them
	BIOS            BIOSPart       // its BIOS by its maker's catalog (v1.4, part 33b)
	Alerts          []alerts.Alert // its open alerts (requirement 13)
	// Keys are BitLocker's recovery keys the server holds of it, and those its inventory names that it doesn't
	// (v1.2, requirement 27)
	Keys []ComputerKey
	// BIOSPassword is what its record holds of its own BIOS password (v1.4, part 33c-3)
	BIOSPassword records.BIOSPasswordState
	// BIOSUpdate is the BIOS update's state its agent gave last (v1.4, part 33d-3c-2; nil: none)
	BIOSUpdate *computers.BIOSUpdate
	// Lost is its lost computer section (v1.2, requirement 30)
	Lost LostPart
	// Wake is its Wake-on-LAN section (v1.4, part 17c; nil: none)
	Wake *WakePart
	// Record is its hardware record (v1.3, requirement 35; nil for none), with its employee's and site's names, and
	// whether the employee's Windows account isn't the last signed-in user
	Record         *records.Record
	RecordEmployee string
	RecordSite     string
	RecordDiffers  bool
	IsAdmin        bool
	Statistics     bool // the account may see its statistics of use (v1.5, part 44c-4a)
	// Events are its newest security events, Losses those not kept and stretches lost (v1.2, requirement 29)
	Events   []events.Stored
	Losses   []EventLoss
	Sections []InvSection
	Now      []InvSection
	Errors   []InvRow
	Changes  []InvChange
}

// BIOSPart is a computer's BIOS on its page (v1.4, part 33b): its own (the inventory's bios), the newest its maker's
// catalog lists as its agent last read it (Catalog nil: not read), and the firmware Windows Update offers it, which
// the scheduled update never installs (a device's only with a BIOS update from its maker).
type BIOSPart struct {
	Own     InvValue // its maker, version and date
	Catalog *agentproto.Firmware
	Maker   string    // the catalog's maker as shown
	Checked time.Time // when the agent read it
	Size    string    // the newest's size in MB ("" unknown)
	FromWU  int       // how many firmware updates Windows Update offers
	Error   string    // the last reading's error (errors.firmware)
	Unusual bool      // the report has one not as an agent gives it (shown as it is among the values now)
}

// biosPart is a report's BIOS part.
func biosPart(report *inventory.Report, updates []inventory.WaitingUpdate) BIOSPart {
	bios, _ := report.Inventory["bios"].(map[string]any)
	p := BIOSPart{Own: invText(bios["maker"], bios["version"], bios["date"]), Catalog: inventory.FirmwareOf(report.Now),
		FromWU: inventory.FirmwareUpdates(updates), Error: report.Errors["firmware"]}
	if _, there := report.Now["firmware"]; there && p.Catalog == nil {
		p.Unusual = true
	}
	if f := p.Catalog; f != nil {
		p.Maker = map[string]string{"dell": "Dell", "lenovo": "Lenovo", "hp": "HP"}[f.Maker]
		p.Checked, _ = time.Parse(time.RFC3339, f.Checked)
		if f.Latest != nil && f.Latest.Size > 0 {
			p.Size = strconv.FormatFloat(math.Round(float64(f.Latest.Size)/(1<<20)*10)/10, 'f', -1, 64)
		}
	}
	return p
}

// InvSection is a section of the report: its rows.
type InvSection struct {
	Name  string
	Known bool // its title is translated (inv.s.<name>)
	Rows  []InvRow
}

// InvRow is a value: its path in its section, the value, and when it last changed.
type InvRow struct {
	Path  string
	Value InvValue
	Since time.Time
}

// InvValue is a value as shown: a yes or no, or a text ("" for none).
type InvValue struct {
	IsBool, Bool bool
	Text         string
}

// InvChange is a change of a value.
type InvChange struct {
	At       time.Time
	Path     string
	Kind     string
	Old, New InvValue
}

func invValue(v any) InvValue {
	switch v := v.(type) {
	case nil:
		return InvValue{}
	case bool:
		return InvValue{IsBool: true, Bool: v}
	case float64:
		return InvValue{Text: strconv.FormatFloat(v, 'f', -1, 64)}
	case string:
		return InvValue{Text: v}
	case []any:
		var parts []string
		for _, e := range v {
			if x := invValue(e); x.IsBool {
				parts = append(parts, strconv.FormatBool(x.Bool))
			} else {
				parts = append(parts, x.Text)
			}
		}
		return InvValue{Text: strings.Join(parts, ", ")}
	case map[string]any: // an empty object: nothing under it
		return InvValue{}
	}
	return InvValue{}
}

// invSectionsOf groups leaves by their first name, in the page's order of sections.
func invSectionsOf(leaves []inventory.Leaf, since func([]string) time.Time) []InvSection {
	by := map[string]*InvSection{}
	var names []string
	for _, l := range leaves {
		s, ok := by[l.Path[0]]
		if !ok {
			s = &InvSection{Name: l.Path[0], Known: slices.Contains(invSections, l.Path[0])}
			by[l.Path[0]] = s
			names = append(names, l.Path[0])
		}
		row := InvRow{Path: strings.Join(l.Path[1:], " › "), Value: invValue(l.Value)}
		if since != nil {
			row.Since = since(l.Path)
		}
		s.Rows = append(s.Rows, row)
	}
	rank := func(n string) int {
		if i := slices.Index(invSections, n); i >= 0 {
			return i
		}
		return len(invSections)
	}
	slices.SortStableFunc(names, func(a, b string) int {
		if ra, rb := rank(a), rank(b); ra != rb {
			return ra - rb
		}
		return strings.Compare(a, b)
	})
	var out []InvSection
	for _, n := range names {
		out = append(out, *by[n])
	}
	return out
}

func (s *Server) computerPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	list, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	i := slices.IndexFunc(list, func(pc computers.Computer) bool { return pc.ID == r.PathValue("computer") })
	sc, err := statements.ScopeOf(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if i < 0 || !sc.May(statements.RightData, list[i].ID) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	p := ComputerPage{Company: c, Computer: list[i], IsAdmin: c.Role == "admin", Statistics: sc.May(statements.RightStatistics, list[i].ID)}
	if p.Alerts, _, err = alerts.List(r.Context(), s.Store, ses.AccountID, c.ID, func(pc string) bool { return pc == p.Computer.ID },
		noNetwork, s.Auth.Now(), 0); err != nil {
		s.internal(w, r, err)
		return
	}
	if p.Events, err = events.List(r.Context(), s.Store, ses.AccountID, c.ID, events.Filter{Computer: p.Computer.ID, Limit: ComputerEvents}); err != nil {
		s.internal(w, r, err)
		return
	}
	if p.Losses, err = s.eventLosses(r, ses, c.ID, []string{p.Computer.ID}, p.Computer.ID, map[string]string{p.Computer.ID: p.Computer.Name}); err != nil {
		s.internal(w, r, err)
		return
	}
	report, changes, since, err := inventory.Of(r.Context(), s.Store, ses.AccountID, c.ID, p.Computer.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	held, err := inventory.BitLockerKeysOf(r.Context(), s.Store, ses.AccountID, c.ID, p.Computer.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p.Keys = computerKeys(held, report)
	if p.BIOSPassword, err = records.BIOSPasswordOf(r.Context(), s.Store, ses.AccountID, c.ID, "", p.Computer.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	if p.BIOSUpdate, err = computers.BIOSUpdateOf(r.Context(), s.Store, ses.AccountID, c.ID, p.Computer.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	if p.Report = report; report != nil {
		p.Health = inventory.HealthOf(report.Inventory, report.Now, s.Auth.Now())
		p.Sections = invSectionsOf(inventory.Leaves(report.Inventory), func(path []string) time.Time {
			return inventory.Since(since, report, path)
		})
		p.Updates, p.UpdatesSearched, p.UpdatesKnown = inventory.UpdatesOf(report.Now)
		p.BIOS = biosPart(report, p.Updates)
		p.Now = invSectionsOf(slices.DeleteFunc(inventory.Leaves(report.Now), func(l inventory.Leaf) bool {
			// shown as their own tables: the updates waiting, the BIOS its maker's catalog lists (when read as an
			// agent gives it)
			return len(l.Path) >= 2 && l.Path[0] == "updates" && l.Path[1] == "waiting" ||
				len(l.Path) >= 1 && l.Path[0] == "firmware" && p.BIOS.Catalog != nil
		}), nil)
		for _, k := range slices.Sorted(func(yield func(string) bool) {
			for k := range report.Errors {
				if !yield(k) {
					return
				}
			}
		}) {
			if k == "firmware" { // shown with its BIOS updates
				continue
			}
			p.Errors = append(p.Errors, InvRow{Path: k, Value: InvValue{Text: report.Errors[k]}})
		}
		for _, ch := range changes {
			p.Changes = append(p.Changes, InvChange{At: ch.At, Path: strings.Join(ch.Path, " › "), Kind: ch.Kind,
				Old: invValue(ch.Old), New: invValue(ch.New)})
		}
	}
	if p.Lost, err = s.lostPart(r, ses, c.ID, p.Computer, c.Role == "admin", report); err != nil {
		s.internal(w, r, err)
		return
	}
	if err := s.computerRecord(r, ses, c, &p); err != nil {
		s.internal(w, r, err)
		return
	}
	if p.Wake, err = s.wakePart(r, ses, c, p.Computer, sc, list); err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, http.StatusOK, "computer", &ses, Page{Data: p})
}

// InventoryPage is the company's computers by their inventory, with a filter.
type InventoryPage struct {
	Company accounts.Company
	Filter  inventory.Filter
	Admins  string // the filter's administrators as typed
	Rows    []InvListRow
	Total   int
}

// InvListRow is a computer as the list shows it.
type InvListRow struct {
	inventory.Row
	Windows, TPM, SecureBoot, BitLocker, Defender InvValue
	TPMNotReady                                   bool     // a TPM there, not ready
	Strangers                                     []string // its administrators the filter doesn't allow
	// Model is its maker and model, BIOSVersion its BIOS's (v1.4, part 33b); NewerBIOS the newer one its maker's
	// catalog lists ("" none), FirmwareWU how many firmware updates Windows Update offers
	Model, BIOSVersion InvValue
	NewerBIOS          string
	FirmwareWU         int
}

// UpdatesWanted is how many Windows updates waiting wmanager installs (requirement 15).
func (r InvListRow) UpdatesWanted() int { return inventory.Wanted(r.Updates) }

func invText(parts ...any) InvValue {
	var out []string
	for _, p := range parts {
		if v := invValue(p); v.IsBool {
			continue
		} else if v.Text != "" {
			out = append(out, v.Text)
		}
	}
	return InvValue{Text: strings.Join(out, " ")}
}

func (s *Server) inventoryPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	q := r.URL.Query()
	p := InventoryPage{Company: c, Admins: strings.TrimSpace(q.Get("admins"))}
	p.Filter = inventory.Filter{Program: strings.TrimSpace(q.Get("program")), Older: strings.TrimSpace(q.Get("older")),
		BitLockerOff: q.Get("bitlocker") == "off", KeyMissing: q.Get("keys") == "missing", Unhealthy: q.Get("health") == "issues", Updates: q.Get("updates") == "waiting",
		Firmware: q.Get("firmware") == "waiting", Model: strings.TrimSpace(q.Get("model"))}
	for _, a := range strings.FieldsFunc(p.Admins, func(r rune) bool { return r == ',' || r == '\n' || r == ';' }) {
		if a = strings.TrimSpace(a); a != "" {
			p.Filter.Admins = append(p.Filter.Admins, a)
		}
	}
	if p.Filter.Program == "" {
		p.Filter.Older = ""
	}
	rows, total, err := inventory.List(r.Context(), s.Store, ses.AccountID, c.ID, p.Filter, s.Auth.Now())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	sc, err := statements.ScopeOf(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !sc.All { // a person: the computers of their units with the right "data"
		rows = slices.DeleteFunc(rows, func(row inventory.Row) bool { return !sc.May(statements.RightData, row.Computer) })
		total = sc.Count(statements.RightData)
	}
	p.Total = total
	for _, row := range rows {
		lr := InvListRow{Row: row}
		lr.Windows = invText(row.System["os"], row.System["version"], row.System["build"])
		lr.Model, lr.BIOSVersion = InvValue{Text: inventory.ModelOf(row.System)}, invText(row.BIOS["version"])
		if f := row.Firmware; f != nil && f.Newer && f.Latest != nil {
			lr.NewerBIOS = f.Latest.Version
		}
		lr.FirmwareWU = inventory.FirmwareUpdates(row.Updates)
		lr.SecureBoot = invValue(row.Security["secure_boot"])
		if present, ok := row.Security["tpm_present"].(bool); ok {
			// none: "no"; there: its version (or "yes"), and whether it isn't ready
			if lr.TPM = invText(row.Security["tpm_version"]); !present || lr.TPM.Text == "" {
				lr.TPM = InvValue{IsBool: true, Bool: present}
			}
			ready, _ := row.Security["tpm_ready"].(bool)
			lr.TPMNotReady = present && !ready
		}
		var drives []string
		for _, d := range slices.Sorted(func(yield func(string) bool) {
			for k := range row.BitLocker {
				if !yield(k) {
					return
				}
			}
		}) {
			v, _ := row.BitLocker[d].(map[string]any)
			pr, _ := v["protection"].(string)
			drives = append(drives, d+" "+pr)
		}
		lr.BitLocker = InvValue{Text: strings.Join(drives, ", ")}
		if rt, ok := row.Defender["realtime"].(bool); ok {
			lr.Defender = InvValue{IsBool: true, Bool: rt}
		}
		if len(p.Filter.Admins) > 0 {
			lr.Strangers = p.Filter.Strangers(row.Admins)
		}
		p.Rows = append(p.Rows, lr)
	}
	s.render(w, r, http.StatusOK, "inventory", &ses, Page{Data: p})
}

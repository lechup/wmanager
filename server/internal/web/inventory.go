package web

import (
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/inventory"
)

// The inventory in the panel (requirement 12, docs/agent.md "The inventory"): a computer's page, with its newest
// report, when each value last changed, and its newest changes. What the computer says of itself: a hacked computer
// can show false values of its own.

// The report's sections in the order the page shows them; any other after them, by name.
var invSections = []string{"system", "last_user", "local_admins", "security", "bitlocker", "defender", "updates",
	"disks", "physical_disks", "battery", "programs", "user_programs"}

// ComputerPage is a computer's page.
type ComputerPage struct {
	Company  accounts.Company
	Computer computers.Computer
	Report   *inventory.Report // nil before its first
	Sections []InvSection
	Now      []InvSection
	Errors   []InvRow
	Changes  []InvChange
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
	if i < 0 {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	p := ComputerPage{Company: c, Computer: list[i]}
	report, changes, since, err := inventory.Of(r.Context(), s.Store, ses.AccountID, c.ID, p.Computer.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if p.Report = report; report != nil {
		p.Sections = invSectionsOf(inventory.Leaves(report.Inventory), func(path []string) time.Time {
			return inventory.Since(since, report, path)
		})
		p.Now = invSectionsOf(inventory.Leaves(report.Now), nil)
		for _, k := range slices.Sorted(func(yield func(string) bool) {
			for k := range report.Errors {
				if !yield(k) {
					return
				}
			}
		}) {
			p.Errors = append(p.Errors, InvRow{Path: k, Value: InvValue{Text: report.Errors[k]}})
		}
		for _, ch := range changes {
			p.Changes = append(p.Changes, InvChange{At: ch.At, Path: strings.Join(ch.Path, " › "), Kind: ch.Kind,
				Old: invValue(ch.Old), New: invValue(ch.New)})
		}
	}
	s.render(w, r, http.StatusOK, "computer", &ses, Page{Data: p})
}

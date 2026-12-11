package web

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The maintenance of the next state (v1.1, requirement 34; docs/v1.1.md): the restart in the window, its notice and
// its deadline, and the groups' windows; offered once every computer's agent takes a state with it
// (verify.MaintenanceLevel), when the next state starts with the default (the restart on, decided 2026-12-02).

// MaintenancePage is the next state's maintenance, for an administrator.
type MaintenancePage struct {
	Company accounts.Company
	Next    statements.Next
	Groups  []string      // the draft's groups, for a new window
	Windows []WindowRow   // the groups' windows, by name
	Default verify.Window // the window of a computer whose groups have none
	Days    []string
	Flash   *Flash
}

// WindowRow is a group's window as the page shows it.
type WindowRow struct {
	Group  string
	Window verify.Window
}

func (s *Server) maintenancePage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showMaintenance(w, r, ses, nil)
}

func (s *Server) showMaintenance(w http.ResponseWriter, r *http.Request, ses auth.Session, f *Flash) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	p := MaintenancePage{Company: c, Next: n, Default: verify.CompanyWindow(n.Draft.Settings), Days: verify.Days, Flash: f}
	for _, g := range statements.Groups(n.Draft) {
		p.Groups = append(p.Groups, g.Name)
	}
	if m := n.Draft.Maintenance; m != nil {
		for _, g := range slices.Sorted(func(yield func(string) bool) {
			for k := range m.Windows {
				if !yield(k) {
					return
				}
			}
		}) {
			p.Windows = append(p.Windows, WindowRow{Group: g, Window: m.Windows[g]})
		}
	}
	s.render(w, r, f.status(), "state_maintenance", &ses, Page{Data: p})
}

// saveMaintenance sets the restart's rule (on or off, the notice's minutes, the deadline's days) and Windows' updates
// in the window (on or off, drivers too).
func (s *Server) saveMaintenance(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	notice, err1 := strconv.Atoi(strings.TrimSpace(r.PostFormValue("notice")))
	deadline, err2 := strconv.Atoi(strings.TrimSpace(r.PostFormValue("deadline")))
	show := func(f *Flash) { s.showMaintenance(w, r, ses, f) }
	if err1 != nil || err2 != nil {
		show(&Flash{Key: "maintenance.numbers", Status: http.StatusBadRequest})
		return
	}
	s.editNext(w, r, ses, "/state/maintenance", show, func(d *verify.StateDraft) error {
		if d.Maintenance == nil {
			return statements.ErrNoMaintenance
		}
		m := *d.Maintenance
		m.Restart, m.NoticeMinutes, m.DeadlineDays = r.PostFormValue("restart") == "1", notice, deadline
		// Drivers with the updates only (verify refuses them alone)
		m.InstallUpdates = r.PostFormValue("install_updates") == "1"
		m.UpdateDrivers = m.InstallUpdates && r.PostFormValue("update_drivers") == "1"
		d.Maintenance = &m
		return nil
	})
}

// setWindow sets a group's window (its days, start and end), or removes it (remove=1).
func (s *Server) setWindow(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	var win *verify.Window
	if r.PostForm.Get("remove") != "1" {
		win = &verify.Window{Days: []string{}, Start: strings.TrimSpace(r.PostForm.Get("start")), End: strings.TrimSpace(r.PostForm.Get("end"))}
		for _, d := range verify.Days { // in the week's order, each once, as the state has them
			if slices.Contains(r.PostForm["days"], d) {
				win.Days = append(win.Days, d)
			}
		}
	}
	s.editNext(w, r, ses, "/state/maintenance", func(f *Flash) { s.showMaintenance(w, r, ses, f) }, func(d *verify.StateDraft) error {
		return statements.SetWindow(d, r.PostForm.Get("group"), win)
	})
}

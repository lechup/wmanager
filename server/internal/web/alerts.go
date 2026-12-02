package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/statements"
)

// The alerts (v1.1, requirement 13): for each member, the open alerts and those that ended in the last 30 days of the
// computers they may see the data of (an administrator: all); for an administrator, the company's settings.

// AlertsShown is how far back the ended alerts are shown, and at most how many.
const (
	AlertsShown    = 30 * 24 * time.Hour
	AlertsShownMax = 300
)

// AlertsPage is the company's alerts, and its settings.
type AlertsPage struct {
	Company  accounts.Company
	IsAdmin  bool
	Open     []alerts.Alert
	Ended    []alerts.Alert
	Settings alerts.Settings // as kept, or as typed after an error
	Kinds    []string
	Saved    bool
	Error    string // why the settings weren't kept: a message's key
}

func (s *Server) alertsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showAlerts(w, r, ses, AlertsPage{Saved: r.URL.Query().Get("saved") == "1"})
}

// mayData is the computers whose data the account may see in the company (an administrator: all).
func (s *Server) mayData(r *http.Request, ses auth.Session, companyID string) (func(string) bool, error) {
	sc, err := statements.ScopeOf(r.Context(), s.Store, ses.AccountID, companyID)
	if err != nil {
		return nil, err
	}
	return func(computer string) bool { return sc.May(statements.RightData, computer) }, nil
}

func (s *Server) showAlerts(w http.ResponseWriter, r *http.Request, ses auth.Session, p AlertsPage) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	p.Company, p.IsAdmin, p.Kinds = c, c.Role == "admin", alerts.Kinds
	may, err := s.mayData(r, ses, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if p.Open, p.Ended, err = alerts.List(r.Context(), s.Store, ses.AccountID, c.ID, may, s.Auth.Now().Add(-AlertsShown), AlertsShownMax); err != nil {
		s.internal(w, r, err)
		return
	}
	status := http.StatusOK
	if p.Error != "" {
		status = http.StatusBadRequest
	} else if p.Settings, err = alerts.SettingsOf(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	s.render(w, r, status, "alerts", &ses, Page{Data: p})
}

// saveAlerts keeps the company's settings of its alerts, as one of its administrators asks.
func (s *Server) saveAlerts(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	number := func(name string) int {
		n, err := strconv.Atoi(strings.TrimSpace(r.PostForm.Get(name)))
		if err != nil {
			return -1 // out of every range: the error below
		}
		return n
	}
	set := alerts.Settings{Kinds: r.PostForm["kinds"], OffDays: number("off_days"), DiskPct: number("disk_pct"),
		DiskGB: number("disk_gb"), RestartDays: number("restart_days"), DefenderDays: number("defender_days")}
	if set.Kinds == nil {
		set.Kinds = []string{}
	}
	switch err := alerts.SetSettings(r.Context(), s.Store, ses.AccountID, c.ID, set, s.Auth.Now()); {
	case errors.Is(err, alerts.ErrNotAdmin), errors.Is(err, alerts.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, alerts.ErrBadSettings):
		s.showAlerts(w, r, ses, AlertsPage{Settings: set, Error: "alerts.bad"})
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/alerts?saved=1#settings", http.StatusSeeOther)
	}
}

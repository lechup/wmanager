package web

import (
	"cmp"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/auth"
	nets "github.com/lechup/wmanager/server/internal/networks"
	"github.com/lechup/wmanager/server/internal/statements"
)

// The alerts (v1.1, requirement 13): for each member, the open alerts and those that ended in the last 30 days of the
// computers they may see the data of (an administrator: all); for an administrator, the company's settings.

// AlertsShown is how far back the ended alerts are shown, and at most how many.
const (
	AlertsShown    = 30 * 24 * time.Hour
	AlertsShownMax = 300
)

// AlertsPage is the company's alerts, and its settings with where they are sent.
type AlertsPage struct {
	Company   accounts.Company
	IsAdmin   bool
	Open      []alerts.Alert
	Ended     []alerts.Alert
	Settings  alerts.Settings // as kept, or as typed after an error
	Kinds     []string
	Languages []string
	HasMail   bool // the server sends e-mail (WMANAGER_SMTP_HOST)
	Webhooks  []alerts.Webhook
	NewSecret string // a webhook just added: its secret, shown only now
	Saved     bool
	Error     string // why the settings or a webhook weren't kept: a message's key
	Tested    bool   // a test sent
	TestError string // why a test wasn't sent: a kept message (alerts.ErrorKey)
}

// AlertText is an alert in words, in a language of the panel (the e-mail's and the webhooks' text, as the panel's
// "alert").
func AlertText(lang string, a alerts.Alert) string {
	switch {
	case a.Kind == alerts.Test:
		return translate(lang, "alerts.test")
	case a.Kind == alerts.Health && a.HealthKind() == "activation":
		return translate(lang, "health.activation")
	case a.Kind == alerts.Health:
		return translate(lang, "health."+a.HealthKind(), a.HealthOf(), a.Detail)
	case a.Kind == alerts.Disk && a.Subject == "": // the drives past alerts.MaxDrives
		return translate(lang, "alerts.diskmore", a.Subject, a.Detail)
	case a.Kind == alerts.Password && a.Subject == "": // the accounts past alerts.MaxAccounts
		return translate(lang, "alerts.passwordmore", a.Subject, a.Detail)
	case (a.Kind == alerts.Admins || a.Kind == alerts.LogCleared || a.Kind == alerts.Threat || a.Kind == alerts.Refused) &&
		strings.HasPrefix(a.Subject, "dropped:"): // how many
		return translate(lang, "alerts."+a.Kind+".dropped", a.Detail)
	case a.Kind == alerts.Admins: // its subject action:event, its detail member<tab>by
		action, _, _ := strings.Cut(a.Subject, ":")
		if action != "added" && action != "removed" {
			action = "changed"
		}
		member, by, _ := strings.Cut(a.Detail, "\t")
		return translate(lang, "alerts.admins."+action, member, by)
	case a.Kind == alerts.Refused: // its detail what and why, tab-separated
		what, why, _ := strings.Cut(a.Detail, "\t")
		return translate(lang, "alerts.refused", refusedWhat(lang, what), orAsk(why))
	case a.Kind == alerts.Threat: // its detail the threat and Defender's path, tab-separated
		threat, path, _ := strings.Cut(a.Detail, "\t")
		return translate(lang, "alerts.threat", orAsk(threat), DefenderPath(path))
	case a.Kind == alerts.LogCleared || a.Kind == alerts.Service || a.Kind == alerts.USB: // two fields, tab-separated
		one, two, _ := strings.Cut(a.Detail, "\t")
		return translate(lang, "alerts."+a.Kind, one, two)
	case a.Kind == alerts.Device:
		return translate(lang, "alerts.device", a.DeviceName)
	case a.Kind == alerts.Supply: // its detail the supply and its %, tab-separated
		supply, pct, _ := strings.Cut(a.Detail, "\t")
		return translate(lang, "alerts.supply", a.DeviceName, supply, pct)
	case a.Kind == alerts.Link && strings.HasPrefix(a.Subject, "down:"): // its detail its minutes
		return translate(lang, "alerts.link.down", a.Detail)
	case a.Kind == alerts.Link: // its detail the % lost
		return translate(lang, "alerts.link.loss", a.Detail)
	case a.Kind == alerts.NewDevice && strings.HasPrefix(a.Subject, "more:"): // its detail how many
		return translate(lang, "alerts.new_device.more", a.Detail)
	case a.Kind == alerts.NewDevice: // its detail its MAC address, address and prefix's maker, tab-separated
		mac, rest, _ := strings.Cut(a.Detail, "\t")
		address, _, _ := strings.Cut(rest, "\t")
		return translate(lang, "alerts.new_device", a.DeviceName, mac, cmp.Or(address, "-"))
	}
	return translate(lang, "alerts."+a.Kind, a.Subject, a.Detail)
}

// noNetwork chooses none of the networks' alerts (a computer's page).
func noNetwork(string) bool { return false }

// seesNetwork chooses the networks a member sees, by id, as the networks' page lists them (v1.4, part 38d: their
// alerts).
func (s *Server) seesNetwork(r *http.Request, ses auth.Session, c accounts.Company) (func(string) bool, error) {
	may, err := s.recordsMay(r, ses, c) // nil for an administrator, who sees them all
	if err != nil || may == nil {
		return func(string) bool { return true }, err
	}
	list, err := nets.List(r.Context(), s.Store, ses.AccountID, c.ID, may)
	if err != nil {
		return nil, err
	}
	sees := map[string]bool{}
	for _, n := range list {
		sees[n.ID] = true
	}
	return func(id string) bool { return sees[id] }, nil
}

// keptMessage is a message kept as its key and what it names (alerts.ErrorKey), in a language.
func keptMessage(lang, kept string) string {
	if k, a := alerts.Message(kept); a != "" {
		return translate(lang, k, a)
	}
	return translate(lang, kept)
}

// Words is a message of the panel in a language (the alerts' e-mail's words).
func Words(lang, key string, args ...any) string { return translate(lang, key, args...) }

func (s *Server) alertsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	q := r.URL.Query()
	s.showAlerts(w, r, ses, AlertsPage{Saved: q.Get("saved") == "1"})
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
	p.Company, p.IsAdmin, p.Kinds, p.Languages = c, c.Role == "admin", alerts.Kinds, languages
	p.HasMail = s.Alerts != nil && s.Alerts.Mail != nil
	may, err := s.mayData(r, ses, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	sees, err := s.seesNetwork(r, ses, c)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if p.Open, p.Ended, err = alerts.List(r.Context(), s.Store, ses.AccountID, c.ID, may, sees, s.Auth.Now().Add(-AlertsShown),
		AlertsShownMax); err != nil {
		s.internal(w, r, err)
		return
	}
	status := http.StatusOK
	switch {
	case p.TestError == alerts.ErrorKey(alerts.ErrTestTooSoon):
		status = http.StatusTooManyRequests
	case p.Error != "" || p.TestError != "":
		status = http.StatusBadRequest
	}
	if p.Error != "alerts.bad" && p.Error != "alerts.bademails" { // else the settings as typed
		if p.Settings, err = alerts.SettingsOf(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	if p.IsAdmin {
		if p.Webhooks, err = alerts.Webhooks(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	s.render(w, r, status, "alerts", &ses, Page{Data: p, NoLang: p.NewSecret != ""})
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
		DiskGB: number("disk_gb"), RestartDays: number("restart_days"), DefenderDays: number("defender_days"),
		Emails: strings.FieldsFunc(r.PostForm.Get("emails"), func(r rune) bool { return r == '\n' || r == '\r' || r == ',' || r == ' ' }),
		Lang:   r.PostForm.Get("lang")}
	if set.Kinds == nil {
		set.Kinds = []string{}
	}
	if !slices.Contains(languages, set.Lang) {
		set.Lang = "en"
	}
	// Other addresses to send the alerts to would outlast a provider taken over, as a webhook would: in a session from
	// SSO they want a passkey checked; the other settings don't (decided 2026-12-29)
	if ses.SSO != "" {
		changed, err := s.alertEmailsChange(r, ses, c.ID, set)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		if changed && !s.steppedUp(w, r, ses) {
			return
		}
	}
	switch err := alerts.SetSettings(r.Context(), s.Store, ses.AccountID, c.ID, set, s.Auth.Now()); {
	case errors.Is(err, alerts.ErrNotAdmin), errors.Is(err, alerts.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, alerts.ErrBadSettings):
		s.showAlerts(w, r, ses, AlertsPage{Settings: set, Error: "alerts.bad"})
	case errors.Is(err, alerts.ErrBadEmails):
		s.showAlerts(w, r, ses, AlertsPage{Settings: set, Error: "alerts.bademails"})
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/alerts?saved=1#settings", http.StatusSeeOther)
	}
}

// alertEmailsChange says whether settings given would change the company's e-mail addresses for its alerts: some
// added or taken away, as the settings are kept (their case aside); settings that won't be kept change none.
func (s *Server) alertEmailsChange(r *http.Request, ses auth.Session, company string, set alerts.Settings) (bool, error) {
	if set.Check() != nil { // (a copy: what it corrects is SetSettings' own to do again)
		return false, nil
	}
	kept, err := alerts.SettingsOf(r.Context(), s.Store, ses.AccountID, company)
	if errors.Is(err, alerts.ErrNotAdmin) || errors.Is(err, alerts.ErrNotMember) {
		return false, nil // refused by SetSettings
	}
	if err != nil {
		return false, err
	}
	of := func(list []string) []string {
		out := make([]string, len(list))
		for i, a := range list {
			out[i] = strings.ToLower(a)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return !slices.Equal(of(kept.Emails), of(set.Emails)), nil
}

// addWebhook adds a webhook to the company's alerts, as one of its administrators asks: its secret shown only now.
func (s *Server) addWebhook(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	_, secret, err := alerts.AddWebhook(r.Context(), s.Store, ses.AccountID, c.ID, r.PostFormValue("url"), s.Auth.Now())
	switch {
	case errors.Is(err, alerts.ErrNotAdmin), errors.Is(err, alerts.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, alerts.ErrTooManyReceivers):
		s.showAlerts(w, r, ses, AlertsPage{Error: "receivers.toomany"})
	case errors.Is(err, alerts.ErrBadWebhook), errors.Is(err, alerts.ErrTooManyWebhooks):
		s.showAlerts(w, r, ses, AlertsPage{Error: "alerts.badwebhook"})
	case err != nil:
		s.internal(w, r, err)
	default:
		s.showAlerts(w, r, ses, AlertsPage{NewSecret: secret})
	}
}

// removeWebhook removes a webhook of the company's alerts, as one of its administrators asks.
func (s *Server) removeWebhook(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	switch err := alerts.RemoveWebhook(r.Context(), s.Store, ses.AccountID, c.ID, r.PostFormValue("id")); {
	case errors.Is(err, alerts.ErrNotAdmin), errors.Is(err, alerts.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, alerts.ErrNoWebhook):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/alerts#webhooks", http.StatusSeeOther)
	}
}

// testAlerts sends a test to the company's e-mail addresses (webhook "") or a webhook, as one of its administrators
// asks, and says whether it went.
func (s *Server) testAlerts(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if s.Alerts == nil {
		s.showAlerts(w, r, ses, AlertsPage{TestError: alerts.ErrorKey(alerts.ErrNoMail)})
		return
	}
	switch err := s.Alerts.SendTest(r.Context(), ses.AccountID, c.ID, r.PostFormValue("webhook"), s.Auth.Now()); {
	case errors.Is(err, alerts.ErrNotAdmin), errors.Is(err, alerts.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, alerts.ErrNoWebhook):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case errors.Is(err, alerts.ErrTestTooSoon):
		s.showAlerts(w, r, ses, AlertsPage{TestError: alerts.ErrorKey(err)})
	case err != nil:
		s.Log.Warn("an alerts' test wasn't sent", "company", c.ID, "err", err) // the detail for the server's log only
		s.showAlerts(w, r, ses, AlertsPage{TestError: alerts.ErrorKey(err)})
	default:
		s.showAlerts(w, r, ses, AlertsPage{Tested: true})
	}
}

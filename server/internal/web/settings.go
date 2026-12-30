package web

import (
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The settings in the panel (stage 4a-4, docs/state.md): a form of the state's settings, with the defaults
// shown. What it saves is checked as a state's settings are
// (verify.CheckSettings), and a setting at fault is said by its field, the form keeping what was typed.

// SettingsPage is the settings' form.
type SettingsPage struct {
	Company  accounts.Company
	Next     statements.Next
	Form     settingsForm
	Defaults settingsForm // today's, shown beside each field
	Days     []string
	Secrets  []string // the state's secrets, for a source's password
	Filled   bool     // the form is today's defaults, not saved yet
	Flash    *Flash
}

// settingsForm is the settings as the form has them: text, so that what was typed is shown again as it was.
type settingsForm struct {
	Days                                         map[string]bool
	Time, InstallURL, InstallSHA256              string
	Sources                                      []sourceForm
	SkipRunning                                  bool
	Processes                                    string // a line per package: "package: process, process"
	RerunDebloat, RemoveApps, OneDrive, Policies bool
	Edge, Privacy                                bool
	RemoveAppx                                   string // a pattern per line
	BrowserPackage, BrowserName, BrowserProgID   string
	AdminAccount                                 string
	RustDesk                                     string
	LogDays, ScriptTimeout, JobTimeout           string
}

type sourceForm struct {
	Name, URL, Priority string
	Enabled             bool
	User, Password      string
}

// empty is a row with no name and no address: the one for a new source, or one emptied to remove its source
// (its user and password left as they were).
func (s sourceForm) empty() bool {
	return strings.TrimSpace(s.Name) == "" && strings.TrimSpace(s.URL) == ""
}

// maxSources is the rows of sources a form is read for: the state takes 20.
const maxSources = 40

func formOf(st verify.Settings) settingsForm {
	f := settingsForm{Days: map[string]bool{}, Time: st.UpdateTime, InstallURL: st.ChocolateyInstallURL,
		InstallSHA256: st.ChocolateyInstallSHA256, SkipRunning: st.SkipRunningPackages, RerunDebloat: st.RerunDebloat, RemoveApps: st.Debloat.RemoveApps,
		OneDrive: st.Debloat.OneDrive, Policies: st.Debloat.Policies, Edge: st.Debloat.Edge, Privacy: st.Privacy,
		RemoveAppx: strings.Join(st.RemoveAppx, "\n"), BrowserPackage: st.DefaultBrowser.Package,
		BrowserName: st.DefaultBrowser.Name, BrowserProgID: st.DefaultBrowser.ProgID, AdminAccount: st.AdminAccount, RustDesk: st.RustDeskServer,
		LogDays: strconv.Itoa(st.LogRetentionDays), ScriptTimeout: strconv.Itoa(st.ScriptTimeoutMinutes),
		JobTimeout: strconv.Itoa(st.JobTimeoutMinutes)}
	for _, d := range st.UpdateDays {
		f.Days[d] = true
	}
	for _, s := range st.ChocolateySources {
		f.Sources = append(f.Sources, sourceForm{Name: s.Name, URL: s.URL, Priority: strconv.Itoa(s.Priority),
			Enabled: s.Enabled, User: s.User, Password: s.PasswordSecret})
	}
	var lines []string
	for _, pkg := range slices.Sorted(maps.Keys(st.RunningProcessMap)) {
		lines = append(lines, strings.TrimSpace(pkg+": "+strings.Join(st.RunningProcessMap[pkg], ", ")))
	}
	f.Processes = strings.Join(lines, "\n")
	return f
}

// readSettingsForm is the form as posted.
func readSettingsForm(r *http.Request) settingsForm {
	v := func(name string) string { return r.PostFormValue(name) }
	on := func(name string) bool { return r.PostFormValue(name) == "1" }
	f := settingsForm{Days: map[string]bool{}, Time: v("time"), InstallURL: v("install_url"), InstallSHA256: v("install_sha256"),
		SkipRunning: on("skip_running"), Processes: v("processes"), RerunDebloat: on("rerun_debloat"), RemoveApps: on("remove_apps"),
		OneDrive: on("onedrive"), Policies: on("policies"), Edge: on("edge"), Privacy: on("privacy"),
		RemoveAppx: v("remove_appx"), BrowserPackage: v("browser_package"), BrowserName: v("browser_name"),
		BrowserProgID: v("browser_progid"), AdminAccount: v("admin_account"), RustDesk: v("rustdesk_server"), LogDays: v("log_days"),
		ScriptTimeout: v("script_timeout"), JobTimeout: v("job_timeout")}
	for _, d := range r.PostForm["days"] {
		f.Days[d] = true
	}
	enabled := map[string]bool{}
	for _, i := range r.PostForm["source_enabled"] {
		enabled[i] = true
	}
	names := r.PostForm["source_name"]
	at := func(field string, i int) string {
		if xs := r.PostForm[field]; i < len(xs) {
			return xs[i]
		}
		return ""
	}
	for i := 0; i < len(names) && i < maxSources; i++ {
		f.Sources = append(f.Sources, sourceForm{Name: names[i], URL: at("source_url", i), Priority: at("source_priority", i),
			Enabled: enabled[strconv.Itoa(i)], User: at("source_user", i), Password: at("source_password", i)})
	}
	return f
}

// settings are the form's settings, or the field at fault when one isn't a value at all (a number, a line of the
// processes); the rest is verify.CheckSettings' to say.
func (f settingsForm) settings() (verify.Settings, *verify.SettingsError) {
	st := verify.Settings{UpdateDays: []string{}, UpdateTime: strings.TrimSpace(f.Time),
		ChocolateyInstallURL: strings.TrimSpace(f.InstallURL), ChocolateyInstallSHA256: strings.TrimSpace(f.InstallSHA256),
		ChocolateySources: []verify.ChocolateySource{}, SkipRunningPackages: f.SkipRunning,
		RunningProcessMap: map[string][]string{}, RerunDebloat: f.RerunDebloat,
		Debloat: verify.Debloat{RemoveApps: f.RemoveApps, OneDrive: f.OneDrive, Policies: f.Policies, Edge: f.Edge},
		Privacy: f.Privacy, RemoveAppx: []string{}, AdminAccount: strings.TrimSpace(f.AdminAccount),
		RustDeskServer: strings.TrimSpace(f.RustDesk),
		DefaultBrowser: verify.DefaultBrowser{Package: strings.TrimSpace(f.BrowserPackage),
			Name: strings.TrimSpace(f.BrowserName), ProgID: strings.TrimSpace(f.BrowserProgID)}}
	for _, d := range verify.Days {
		if f.Days[d] {
			st.UpdateDays = append(st.UpdateDays, d)
		}
	}
	for i, s := range f.Sources {
		name, url, prio := strings.TrimSpace(s.Name), strings.TrimSpace(s.URL), strings.TrimSpace(s.Priority)
		if s.empty() {
			continue // the row for a new source, or one emptied to remove it
		}
		who := name
		if who == "" { // a source is said by its name: one without is said by its row
			return st, &verify.SettingsError{Field: "source_name", Value: "#" + strconv.Itoa(i+1)}
		}
		p := 0
		if prio != "" {
			n, err := strconv.Atoi(prio)
			if err != nil {
				return st, &verify.SettingsError{Field: "source_priority", Value: who}
			}
			p = n
		}
		st.ChocolateySources = append(st.ChocolateySources, verify.ChocolateySource{Name: name, URL: url, Priority: p,
			Enabled: s.Enabled, User: strings.TrimSpace(s.User), PasswordSecret: s.Password})
	}
	seen := map[string]bool{}
	for _, l := range lines(f.Processes) {
		pkg, procs, ok := strings.Cut(l, ":")
		pkg = strings.TrimSpace(pkg)
		if !ok || seen[strings.ToLower(pkg)] {
			return st, &verify.SettingsError{Field: "running_process_map", Value: clipped(l)}
		}
		seen[strings.ToLower(pkg)] = true
		list := []string{}
		for p := range strings.SplitSeq(procs, ",") {
			if p = strings.TrimSpace(p); p != "" {
				list = append(list, p)
			}
		}
		st.RunningProcessMap[pkg] = list
	}
	st.RemoveAppx = append(st.RemoveAppx, lines(f.RemoveAppx)...)
	for _, n := range []struct {
		field, text string
		to          *int
	}{{"log_retention_days", f.LogDays, &st.LogRetentionDays}, {"script_timeout_minutes", f.ScriptTimeout, &st.ScriptTimeoutMinutes},
		{"job_timeout_minutes", f.JobTimeout, &st.JobTimeoutMinutes}} {
		v, err := strconv.Atoi(strings.TrimSpace(n.text))
		if err != nil {
			return st, &verify.SettingsError{Field: n.field}
		}
		*n.to = v
	}
	return st, nil
}

// lines are a text box's lines, each trimmed, the empty ones left out.
func lines(text string) []string {
	var out []string
	for l := range strings.SplitSeq(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func clipped(s string) string {
	if r := []rune(s); len(r) > 80 {
		return string(r[:80]) + "…"
	}
	return s
}

// settingsFlash is what a setting at fault says: its field's rule, and the value at fault if there is one.
func settingsFlash(se *verify.SettingsError) *Flash {
	return &Flash{Key: "settings.bad." + se.Field, Value: se.Value}
}

func (s *Server) settingsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showSettings(w, r, ses, nil, r.URL.Query().Get("defaults") == "1", nil)
}

// showSettings shows the form: typed (what was posted) when there is, else today's defaults when filled, else the
// next state's settings.
func (s *Server) showSettings(w http.ResponseWriter, r *http.Request, ses auth.Session, typed *settingsForm, filled bool, f *Flash) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	p := SettingsPage{Company: c, Next: n, Defaults: formOf(verify.DefaultSettings()), Days: verify.Days,
		Secrets: n.Draft.Secrets, Filled: filled && typed == nil, Flash: f}
	switch {
	case typed != nil:
		p.Form = *typed
	case filled:
		p.Form = p.Defaults
	default:
		p.Form = formOf(n.Draft.Settings)
	}
	// the sources, then one row for a new one (a refused form's empty rows not shown again)
	p.Form.Sources = append(slices.DeleteFunc(slices.Clone(p.Form.Sources), sourceForm.empty), sourceForm{})
	s.render(w, r, f.status(), "state_settings", &ses, Page{Data: p})
}

func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	typed := readSettingsForm(r)
	show := func(f *Flash) {
		if f.Key == "state.changed" { // what was typed is kept here, not the state as it is now
			f.Key = "settings.changed"
		}
		s.showSettings(w, r, ses, &typed, false, f)
	}
	st, se := typed.settings()
	if se != nil {
		show(settingsFlash(se))
		return
	}
	if c, ok, err := s.companyOf(r, ses); err == nil && ok && st.AdminAccount != "" { // provisioning would take an employee's over
		if used, err := records.AccountInUse(r.Context(), s.Store, ses.AccountID, c.ID, st.AdminAccount); err != nil {
			s.internal(w, r, err)
			return
		} else if used {
			show(settingsFlash(&verify.SettingsError{Field: "admin_account_employee", Value: st.AdminAccount}))
			return
		}
	}
	// A Chocolatey install script's SHA-256 only once every computer's agent takes a state with it (level 6): one
	// before would refuse the state. One the draft has already is kept.
	if st.NeedsInstallHashLevel() {
		c, ok := s.adminCompany(w, r, ses)
		if !ok {
			return
		}
		n, ok := s.nextOf(w, r, ses, c)
		if !ok {
			return
		}
		if n.OldInstallHash > 0 && n.Draft.Settings.ChocolateyInstallSHA256 != st.ChocolateyInstallSHA256 {
			show(&Flash{Key: "settings.installsha256.refused", Status: http.StatusConflict})
			return
		}
	}
	s.editNext(w, r, ses, "/state/settings", show, func(d *verify.StateDraft) error {
		if err := verify.CheckSettings(st, d.Secrets); err != nil {
			return err
		}
		d.Settings = st
		return nil
	})
}

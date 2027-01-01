package verify

import (
	"maps"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Settings are the company's part of the serverless version's provision.config.psd1, by its names (docs/state.md):
// what the payload does on every computer besides the groups' content. Every member is written out (but
// ChocolateyInstallSHA256 when empty); a new company's draft starts with DefaultSettings.
type Settings struct {
	UpdateDays           []string            `json:"update_days"` // Monday to Sunday, as today's UpdateDays
	UpdateTime           string              `json:"update_time"` // HH:mm, the computer's local time
	ChocolateyInstallURL string              `json:"chocolatey_install_url"`
	ChocolateySources    []ChocolateySource  `json:"chocolatey_sources"`
	SkipRunningPackages  bool                `json:"skip_running_packages"`
	RunningProcessMap    map[string][]string `json:"running_process_map"` // a package's processes
	RerunDebloat         bool                `json:"rerun_debloat"`
	Debloat              Debloat             `json:"debloat"`
	Privacy              bool                `json:"privacy"`
	RemoveAppx           []string            `json:"remove_appx"` // patterns, as PowerShell's -like takes them
	DefaultBrowser       DefaultBrowser      `json:"default_browser"`
	AdminAccount         string              `json:"admin_account"` // the local administrator made at provisioning, or ""
	LogRetentionDays     int                 `json:"log_retention_days"`
	ScriptTimeoutMinutes int                 `json:"script_timeout_minutes"`
	JobTimeoutMinutes    int                 `json:"job_timeout_minutes"`
	// RustDeskServer is the company's RustDesk server (a name or an address, its ID and relay on their usual ports),
	// or "": what an isolated computer lets through besides the wmanager server (lib\Isolation.ps1), signed here so a
	// server can't widen an isolation.
	RustDeskServer string `json:"rustdesk_server"`
	// ChocolateyInstallSHA256 is the SHA-256 (hex, either case) of the install script at ChocolateyInstallURL when
	// that isn't Chocolatey's own (ChocolateyOwnInstallURL): a computer runs a mirror's script only with it, and
	// Chocolatey's own only validly signed by Chocolatey Software, Inc (decided 2026-12-29). Left out when empty; a
	// state with it is level 6's (InstallHashLevel).
	ChocolateyInstallSHA256 string `json:"chocolatey_install_sha256,omitzero"`
}

// ChocolateySource is a package source. Its password is never in the state: PasswordSecret names the secret that
// holds it, or is empty.
type ChocolateySource struct {
	Name           string `json:"name"`
	URL            string `json:"url"`
	Priority       int    `json:"priority"`
	Enabled        bool   `json:"enabled"`
	User           string `json:"user"`
	PasswordSecret string `json:"password_secret"`
}

// Debloat is what today's Debloat turns on.
type Debloat struct {
	RemoveApps bool `json:"remove_apps"`
	OneDrive   bool `json:"onedrive"`
	Policies   bool `json:"policies"`
	Edge       bool `json:"edge"`
}

// DefaultBrowser is the browser made the default, or none when Package is empty.
type DefaultBrowser struct {
	Package string `json:"package"`
	Name    string `json:"name"`
	ProgID  string `json:"prog_id"`
}

// ChocolateyOwnInstallURL is Chocolatey's own install script, whose signature the computers check.
const ChocolateyOwnInstallURL = "https://community.chocolatey.org/install.ps1"

// InstallHashLevel is the level a computer must take for a state with a Chocolatey install script's SHA-256
// (Settings.ChocolateyInstallSHA256): an agent before it parses the state strictly and refuses it.
const InstallHashLevel = 6

// NeedsInstallHashLevel says whether the settings have anything of level 6 (InstallHashLevel).
func (st Settings) NeedsInstallHashLevel() bool { return st.ChocolateyInstallSHA256 != "" }

// Days are the days of the week as the settings name them.
var Days = []string{"Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"}

// DefaultSettings are the serverless version's example provision.config.psd1's, which a new company's draft starts with.
func DefaultSettings() Settings {
	return Settings{
		UpdateDays:           slices.Clone(Days),
		UpdateTime:           "12:00",
		ChocolateyInstallURL: ChocolateyOwnInstallURL,
		ChocolateySources:    []ChocolateySource{{Name: "chocolatey", URL: "https://community.chocolatey.org/api/v2/", Enabled: true}},
		SkipRunningPackages:  true,
		RunningProcessMap: map[string][]string{
			"googlechrome":      {"chrome"},
			"libreoffice-fresh": {"soffice", "soffice.bin"},
			"libreoffice-still": {"soffice", "soffice.bin"},
			"sumatrapdf":        {"SumatraPDF"},
			"7zip":              {"7zFM", "7zG"},
			"vlc":               {"vlc"},
			"notepadplusplus":   {"notepad++"},
			"rustdesk":          {}, // runs as a service all the time; checking the process would defer it forever
			"firefox":           {"firefox"},
		},
		RerunDebloat: true,
		Debloat:      Debloat{RemoveApps: true, OneDrive: true, Policies: true, Edge: true},
		Privacy:      true,
		RemoveAppx: []string{"MSTeams", "MicrosoftTeams", "Microsoft.Copilot", "Microsoft.Windows.Ai.Copilot.Provider",
			"Microsoft.MicrosoftOfficeHub", "MicrosoftWindows.Client.WebExperience", "Microsoft.BingNews",
			"Microsoft.BingWeather", "Microsoft.BingSearch", "Microsoft.GamingApp", "Microsoft.XboxApp", "Microsoft.Xbox.TCUI",
			"Microsoft.XboxGamingOverlay", "Microsoft.XboxGameOverlay", "Microsoft.XboxIdentityProvider",
			"Microsoft.XboxSpeechToTextOverlay", "Microsoft.MicrosoftSolitaireCollection", "Clipchamp.Clipchamp",
			"Microsoft.YourPhone", "Microsoft.549981C3F5F10", "Microsoft.OutlookForWindows",
			"microsoft.windowscommunicationsapps", "Microsoft.Todos", "MicrosoftCorporationII.MicrosoftFamily",
			"Microsoft.WindowsFeedbackHub", "Microsoft.GetHelp", "Microsoft.Getstarted", "Microsoft.PowerAutomateDesktop",
			"Microsoft.WindowsMaps", "Microsoft.Windows.DevHome", "MicrosoftCorporationII.QuickAssist"},
		DefaultBrowser:       DefaultBrowser{Package: "googlechrome", Name: "Google Chrome", ProgID: "ChromeHTML"},
		LogRetentionDays:     90,
		ScriptTimeoutMinutes: 15,
		JobTimeoutMinutes:    10,
	}
}

var (
	clock       = regexp.MustCompile(`^([01][0-9]|2[0-3]):[0-5][0-9]$`)
	packageName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	processName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+-]{0,99}$`)
	// accountName is today's rule for the administrator account (Test-WmAccountName)
	accountName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,19}$`)
	// a host's name (letters, digits, -, dots between) or an IPv4 address; an IPv6 one is checked apart
	hostName = regexp.MustCompile(`^(?i)[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*$`)
	// sourceURL is a Chocolatey source: an address, or a folder on the computer or a share
	sourceURL   = regexp.MustCompile(`^(https?://[^\s"<>]+|[A-Za-z]:\\[^\r\n"<>]+|\\\\[^\\\s"<>]+\\[^\r\n"<>]+)$`)
	appxPattern = regexp.MustCompile(`^[A-Za-z0-9.*?_-]{1,200}$`)
	progID      = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)
	sha256Hex   = regexp.MustCompile(`^[0-9A-Fa-f]{64}$`)
)

// SettingsError is a setting that isn't one today's payload takes: Field names it (one of SettingFields), Value is
// the value at fault where one is (a source's name, a package, a pattern), for the panel to say which.
type SettingsError struct {
	Field, Value string
	err          error
}

func (e *SettingsError) Error() string {
	if e.err == nil { // one the panel's form makes, of a value it couldn't read
		return "settings: " + e.Field
	}
	return e.err.Error()
}
func (e *SettingsError) Unwrap() error { return e.err }

// SettingFields are the fields a SettingsError names.
var SettingFields = []string{"update_days", "update_time", "chocolatey_install_url", "chocolatey_install_sha256",
	"chocolatey_sources", "source_name", "source_url", "source_priority", "source_user", "source_password_secret",
	"running_process_map", "remove_appx", "default_browser", "admin_account", "log_retention_days",
	"script_timeout_minutes", "job_timeout_minutes"}

func badSetting(field, value, format string, args ...any) error {
	return &SettingsError{Field: field, Value: clip(value), err: bad(format, args...)}
}

// CheckSettings checks settings as a state's are, with the names of the state's secrets.
func CheckSettings(st Settings, secrets []string) error {
	m := make(map[string]string, len(secrets))
	for _, n := range secrets {
		m[n] = "-"
	}
	return checkSettings(&st, m)
}

// checkSettings checks the settings: each value one today's payload takes, and a source's password the name of
// one of the state's secrets.
func checkSettings(st *Settings, secrets map[string]string) error {
	if len(st.UpdateDays) == 0 {
		return badSetting("update_days", "", "settings: update_days: at least one day")
	}
	last := -1
	for _, d := range st.UpdateDays {
		// each once, in the week's order: one way to write each choice of days
		i := slices.Index(Days, d)
		if i <= last {
			return badSetting("update_days", d, "settings: update_days: %q bad, twice or out of the week's order", clip(d))
		}
		last = i
	}
	if !clock.MatchString(st.UpdateTime) {
		return badSetting("update_time", "", "settings: update_time %q is not HH:mm", clip(st.UpdateTime))
	}
	if u, err := url.Parse(st.ChocolateyInstallURL); err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil ||
		len(st.ChocolateyInstallURL) > 500 || !printable(st.ChocolateyInstallURL) {
		return badSetting("chocolatey_install_url", "", "settings: chocolatey_install_url is not an https address")
	}
	if h := st.ChocolateyInstallSHA256; h != "" && !sha256Hex.MatchString(h) {
		return badSetting("chocolatey_install_sha256", "", "settings: chocolatey_install_sha256 is not a SHA-256 in hex")
	}
	if len(st.ChocolateySources) > 20 {
		return badSetting("chocolatey_sources", "", "settings: chocolatey_sources: more than 20")
	}
	names := map[string]bool{}
	for _, s := range st.ChocolateySources {
		if !packageName.MatchString(s.Name) || names[strings.ToLower(s.Name)] {
			return badSetting("source_name", s.Name, "settings: a Chocolatey source's name %q bad or twice", clip(s.Name))
		}
		names[strings.ToLower(s.Name)] = true
		if len(s.URL) > 500 || !printable(s.URL) || !sourceURL.MatchString(s.URL) || strings.TrimSpace(s.URL) != s.URL {
			return badSetting("source_url", s.Name, "settings: Chocolatey source %s: url is not an address, a folder or a share", s.Name)
		}
		if s.Priority < 0 || s.Priority > 1000 {
			return badSetting("source_priority", s.Name, "settings: Chocolatey source %s: priority 0 to 1000", s.Name)
		}
		if len([]rune(s.User)) > 100 || !printable(s.User) || strings.TrimSpace(s.User) != s.User {
			return badSetting("source_user", s.Name, "settings: Chocolatey source %s: user", s.Name)
		}
		if s.PasswordSecret != "" && secrets[s.PasswordSecret] == "" {
			return badSetting("source_password_secret", s.Name, "settings: Chocolatey source %s: its password's secret %q is not in the state", s.Name,
				clip(s.PasswordSecret))
		}
	}
	if len(st.RunningProcessMap) > 500 {
		return badSetting("running_process_map", "", "settings: running_process_map: more than 500")
	}
	pkgs := map[string]bool{}
	for _, pkg := range slices.Sorted(maps.Keys(st.RunningProcessMap)) { // in order: the same one said each time
		procs := st.RunningProcessMap[pkg]
		// once regardless of case: the payload reads them as a PowerShell hashtable's keys
		if !packageName.MatchString(pkg) || pkgs[strings.ToLower(pkg)] {
			return badSetting("running_process_map", pkg, "settings: running_process_map: package %q bad or twice", clip(pkg))
		}
		pkgs[strings.ToLower(pkg)] = true
		if len(procs) > 20 {
			return badSetting("running_process_map", pkg, "settings: running_process_map: %s: more than 20", pkg)
		}
		for _, p := range procs {
			if !processName.MatchString(p) || strings.TrimSpace(p) != p {
				return badSetting("running_process_map", pkg, "settings: running_process_map: %s: process %q", pkg, clip(p))
			}
		}
	}
	if len(st.RemoveAppx) > 500 {
		return badSetting("remove_appx", "", "settings: remove_appx: more than 500")
	}
	for _, p := range st.RemoveAppx {
		if !appxPattern.MatchString(p) {
			return badSetting("remove_appx", p, "settings: remove_appx: %q", clip(p))
		}
	}
	if b := st.DefaultBrowser; b.Package == "" {
		if b.Name != "" || b.ProgID != "" {
			return badSetting("default_browser", "", "settings: default_browser: a name or prog_id without a package")
		}
	} else if !packageName.MatchString(b.Package) || checkName("settings: default_browser: name", b.Name) != nil ||
		strings.ContainsAny(b.Name, `"'<>&`) || !progID.MatchString(b.ProgID) {
		// the name and ProgId are written into Windows' default associations, an XML file
		return badSetting("default_browser", "", "settings: default_browser")
	}
	if a := st.AdminAccount; a != "" && (!accountName.MatchString(a) || strings.HasSuffix(a, ".")) {
		return badSetting("admin_account", "", "settings: admin_account %q is not as today's payload takes it (letters, digits, ., _, -)", clip(a))
	}
	if st.LogRetentionDays < 1 || st.LogRetentionDays > 3650 {
		return badSetting("log_retention_days", "", "settings: log_retention_days 1 to 3650")
	}
	if st.ScriptTimeoutMinutes < 1 || st.ScriptTimeoutMinutes > 1440 {
		return badSetting("script_timeout_minutes", "", "settings: the time limits are 1 to 1440 minutes")
	}
	if st.JobTimeoutMinutes < 1 || st.JobTimeoutMinutes > 1440 {
		return badSetting("job_timeout_minutes", "", "settings: the time limits are 1 to 1440 minutes")
	}
	if h := st.RustDeskServer; h != "" && !rustDeskHost(h) {
		return badSetting("rustdesk_server", "", "settings: rustdesk_server %q is not a host's name or an address (no port: its usual ones)", clip(h))
	}
	return nil
}

// rustDeskHost says whether h is a host's name whose last label starts with a letter (one of digits, "10.1", or in hex,
// "1.2.3.0xa", is an address .NET reads loosely), or an address another computer can be (not unspecified, loopback or
// multicast; no zone).
func rustDeskHost(h string) bool {
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsLoopback() && !ip.IsMulticast()
	}
	labels := strings.Split(h, ".")
	last := strings.ToLower(labels[len(labels)-1])
	return len(h) <= 253 && hostName.MatchString(h) && last != "" && last[0] >= 'a' && last[0] <= 'z'
}

// printable says whether s has no control, formatting or invisible character.
func printable(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp, unicode.Co, unicode.Cs) || invisible[r] {
			return false
		}
	}
	return true
}

// --- people

// Person is someone who isn't an administrator (requirement 24): their signing keys, their units (groups and
// single computers, by id), the rights the computers check there, and the secrets their jobs may use.
type Person struct {
	Name      string   `json:"name"`
	Keys      []Key    `json:"keys"`
	Groups    []string `json:"groups"`
	Computers []string `json:"computers"`
	Rights    []string `json:"rights"`
	Secrets   []string `json:"secrets"`
}

// Rights a person may have that the computers check: single jobs, and a remote session's parts (v2).
var Rights = []string{"jobs", "screen", "keyboard", "files", "privacy"}

const maxPeople = 1000

// checkPeople checks the state's people: each once, their keys each once among them all, their units and secrets
// the state's. That no key of theirs is an administrator's is checked against the admin list (peopleApart).
func checkPeople(s *State) error {
	computers := map[string]bool{}
	for _, c := range s.Computers {
		computers[c.ID] = true
	}
	names, keys := map[string]bool{}, map[string]bool{}
	for _, p := range s.People {
		if err := checkName("a person's name", p.Name); err != nil {
			return err
		}
		if names[strings.ToLower(p.Name)] {
			return bad("state: the person %q twice", p.Name)
		}
		names[strings.ToLower(p.Name)] = true
		if err := checkKeys("person "+p.Name, p.Keys, keys); err != nil {
			return err
		}
		if err := checkNames("state: groups of "+p.Name, p.Groups, 100); err != nil {
			return err
		}
		if len(p.Computers) > maxItems {
			return bad("state: too many items")
		}
		ids := map[string]bool{}
		for _, id := range p.Computers {
			if !computers[id] || ids[id] {
				return bad("state: computers of %s: %s not in the state, or twice", p.Name, short(id))
			}
			ids[id] = true
		}
		if len(p.Rights) == 0 {
			return bad("state: %s has no right", p.Name)
		}
		rights := map[string]bool{}
		for _, r := range p.Rights {
			if !slices.Contains(Rights, r) || rights[r] {
				return bad("state: rights of %s: %q bad or twice", p.Name, clip(r))
			}
			rights[r] = true
		}
		if err := checkSecretNames("state: secrets of "+p.Name, p.Secrets, 100); err != nil {
			return err
		}
		for _, n := range p.Secrets {
			if s.Secrets[n] == "" {
				return bad("state: secrets of %s: %q is not in the state", p.Name, n)
			}
		}
	}
	return nil
}

// CheckPersonName checks a person's name as the state takes it: 1 to 100 characters with no space around them and
// nothing that hides (control, formatting or invisible characters).
func CheckPersonName(name string) error { return checkName("a person's name", name) }

// peopleApart refuses a state that gives a person a key of the admin list it is signed under, or an
// administrator's name: an administrator's key signs as an administrator, a person's only as that person, and each
// is shown by their name.
func peopleApart(s *State, a *Admins) error {
	admin := a.keys()
	names := map[string]bool{}
	for _, ad := range a.Administrators {
		names[strings.ToLower(ad.Name)] = true
	}
	for _, p := range s.People {
		if names[strings.ToLower(p.Name)] {
			return bad("state: the person %q has an administrator's name", p.Name)
		}
		for _, k := range p.Keys {
			if _, ok := admin[k.ID]; ok {
				return bad("state: %s has an administrator's key, %s", p.Name, short(k.ID))
			}
		}
	}
	return nil
}

// --- a computer's view

// Maintenance is when a company's computers may be disturbed (v1.1, requirements 34 and 15; docs/v1.1.md): the
// groups' maintenance windows, and the restart a computer needs, in its window after a notice to the signed-in user,
// who may postpone it until a deadline. A state without it is v1.0's: no computer restarts by itself. An agent of
// v1.0 refuses a state with it (it parses strictly), so the panel offers it once every computer's agent takes it
// (MaintenanceLevel).
type Maintenance struct {
	Restart       bool `json:"restart"`        // a restart needed happens in the window, after the notice
	NoticeMinutes int  `json:"notice_minutes"` // the notice before it (1 to 60)
	DeadlineDays  int  `json:"deadline_days"`  // how long the user may postpone it (0 to 14 days)
	// InstallUpdates: Windows' updates installed in the window (requirement 15, decided 2026-12-02: security,
	// critical, rollups, definitions and plain updates); UpdateDrivers: drivers too (never firmware), with them only.
	// Left out when false (a state of level 2, before them, has neither), each true one makes the state level 3's
	// (MaintenanceLevel)
	InstallUpdates bool              `json:"install_updates,omitzero"`
	UpdateDrivers  bool              `json:"update_drivers,omitzero"`
	Windows        map[string]Window `json:"windows"` // by group; a computer without one has the company's
}

// Window is a maintenance window: on each of its days (Days' names, in the week's order), from start to end (HH:mm,
// the computer's local time; an end not after the start is the next day's).
type Window struct {
	Days  []string `json:"days"`
	Start string   `json:"start"`
	End   string   `json:"end"`
}

// StateLevel is the level of the state's format this code takes, which an agent tells in its poll: an agent of v1.0
// tells none (level 1); 2 took the maintenance without Windows' updates; 3 took them (MaintenanceLevel); 4 takes the
// audit log's period (AuditKeepLevel), and jobs of a library item with values (JobValuesLevel); 5 the networks, the
// computers' MAC addresses and the wake action (NetworksLevel); 6 a Chocolatey install script's SHA-256
// (InstallHashLevel); 7 the statistics of the computers' use (ActivityLevel, v1.5; told from part 44e-3b, the agent
// showing their notice). An agent parses a state strictly, so a state is given only what every computer of the
// company takes.
const StateLevel = ActivityLevel

// MaintenanceLevel is the level a computer must take for a state with Maintenance (v1.1).
const MaintenanceLevel = 3

// AuditKeepLevel is the level a computer must take for a state with AuditKeep (v1.3, requirement 26b).
const AuditKeepLevel = 4

// The audit log's period (State.AuditKeep), in days: 0 keeps it whole, else from MinAuditKeep to MaxAuditKeep
// (decided 2026-12-09: 2 years at least).
const (
	MinAuditKeep = 730
	MaxAuditKeep = 36600
)

// checkAuditKeep checks a state's audit log period.
func checkAuditKeep(days int) error {
	if days != 0 && (days < MinAuditKeep || days > MaxAuditKeep) {
		return bad("state: audit_keep 0, or %d to %d days", MinAuditKeep, MaxAuditKeep)
	}
	return nil
}

// DefaultMaintenance is the maintenance a next state starts with once every computer of the company takes it
// (decided 2026-12-02: the restart in the window and Windows' updates installed in it on by default, which an
// administrator may turn off before signing): a restart after a notice of 15 minutes, postponed 3 days at most,
// Windows' updates without drivers, no group with a window of its own.
func DefaultMaintenance() *Maintenance {
	return &Maintenance{Restart: true, NoticeMinutes: 15, DeadlineDays: 3, InstallUpdates: true, Windows: map[string]Window{}}
}

// CompanyWindow is the window of a computer whose groups have none: the scheduled update's days, from its time for
// two hours.
func CompanyWindow(st Settings) Window {
	end := st.UpdateTime
	if t, err := time.Parse("15:04", st.UpdateTime); err == nil {
		end = t.Add(2 * time.Hour).Format("15:04")
	}
	return Window{Days: slices.Clone(st.UpdateDays), Start: st.UpdateTime, End: end}
}

// ComputerMaintenance is a computer's part of the maintenance: the restart's rule and its window (a group's, named
// by WindowOf, or the company's: WindowOf "").
type ComputerMaintenance struct {
	Restart        bool
	NoticeMinutes  int
	DeadlineDays   int
	InstallUpdates bool
	UpdateDrivers  bool
	Window         Window
	WindowOf       string
}

// checkWindow checks a window: its days each once in the week's order, its times HH:mm, not the same.
func checkWindow(what string, w Window) error {
	if len(w.Days) == 0 {
		return bad("%s: at least one day", what)
	}
	last := -1
	for _, d := range w.Days {
		i := slices.Index(Days, d)
		if i <= last {
			return bad("%s: day %q bad, twice or out of the week's order", what, clip(d))
		}
		last = i
	}
	if !clock.MatchString(w.Start) || !clock.MatchString(w.End) || w.Start == w.End {
		return bad("%s: start and end are HH:mm, not the same", what)
	}
	return nil
}

// checkMaintenance checks a state's maintenance.
func checkMaintenance(m *Maintenance) error {
	if m == nil {
		return nil
	}
	if m.NoticeMinutes < 1 || m.NoticeMinutes > 60 {
		return bad("state: maintenance: notice_minutes 1 to 60")
	}
	if m.DeadlineDays < 0 || m.DeadlineDays > 14 {
		return bad("state: maintenance: deadline_days 0 to 14")
	}
	if m.UpdateDrivers && !m.InstallUpdates {
		return bad("state: maintenance: update_drivers with install_updates only")
	}
	if len(m.Windows) > maxItems {
		return bad("state: too many items")
	}
	if err := checkNames("state: groups with a window", slices.Collect(maps.Keys(m.Windows)), maxItems); err != nil {
		return err
	}
	for g, w := range m.Windows {
		if err := checkWindow("state: window of group "+clip(g), w); err != nil {
			return err
		}
	}
	return nil
}

// View is what a state gives one computer: its groups, in the order their content runs, whether the state lists
// it (only a listed computer gets the common package list), the wmanager version it takes, and its maintenance (nil
// for a state without: v1.0's behaviour).
type View struct {
	Groups      []string
	Listed      bool
	Version     GroupVersion
	Maintenance *ComputerMaintenance
}

// ViewOf is the view of the computer with the id given (decided 2026-11-29): a computer the state lists gets the
// default groups, then its own, each once (regardless of case), as today's Default and Computers; one it doesn't
// list gets the groups of default_new only. Its version is the first that has one of its own groups that aren't
// default groups too, then of the rest, then the state's (today's Get-WmVersionGroupOrder); its maintenance window
// the first in that order too, then the company's (CompanyWindow).
func (s *State) ViewOf(id string) View {
	var own []string
	v := View{}
	for _, c := range s.Computers {
		if c.ID == id {
			v.Listed, own = true, c.Groups
		}
	}
	seen := map[string]bool{}
	add := func(gs []string) {
		for _, g := range gs {
			if !seen[strings.ToLower(g)] {
				seen[strings.ToLower(g)] = true
				v.Groups = append(v.Groups, g)
			}
		}
	}
	if v.Listed {
		add(s.Default)
		add(own)
	} else {
		add(s.DefaultNew)
	}
	v.Version = GroupVersion{Name: s.Version.Name, Files: s.Version.Files}
	var first, then []string
	for _, g := range v.Groups {
		if v.Listed && !slices.ContainsFunc(s.Default, func(d string) bool { return strings.EqualFold(d, g) }) {
			first = append(first, g)
		} else {
			then = append(then, g)
		}
	}
	order := append(first, then...)
	for _, g := range order {
		if gv, ok := s.groupVersion(g); ok {
			v.Version = gv
			break
		}
	}
	if m := s.Maintenance; m != nil {
		v.Maintenance = &ComputerMaintenance{Restart: m.Restart, NoticeMinutes: m.NoticeMinutes, DeadlineDays: m.DeadlineDays,
			InstallUpdates: m.InstallUpdates, UpdateDrivers: m.UpdateDrivers, Window: CompanyWindow(s.Settings)}
	found:
		for _, g := range order {
			for name, w := range m.Windows {
				if strings.EqualFold(name, g) {
					v.Maintenance.Window, v.Maintenance.WindowOf = w, name
					break found
				}
			}
		}
	}
	return v
}

// groupVersion is a group's own version, its name compared regardless of case.
func (s *State) groupVersion(g string) (GroupVersion, bool) {
	for name, gv := range s.Version.Groups {
		if strings.EqualFold(name, g) {
			return gv, true
		}
	}
	return GroupVersion{}, false
}

// --- a state's draft

// StateDraft is a state as the panel prepares it and wmanager-sign signs it from (docs/statements.md, "A state's
// draft"): everything but what wmanager-sign sets itself (the format, type, time, company, admin list, serial and
// server), with the secrets by name, their hashes coming from the state held or from values typed.
type StateDraft struct {
	Computers  []Computer        `json:"computers"`
	Default    []string          `json:"default"`
	DefaultNew []string          `json:"default_new"`
	Files      map[string]string `json:"files"`
	Version    Version           `json:"version"`
	Release    string            `json:"release"`
	Settings   Settings          `json:"settings"`
	Secrets    []string          `json:"secrets"`
	People     []Person          `json:"people"`
	Actions    []Action          `json:"actions"`
	// Maintenance is v1.1's (nil: none, a state v1.0's agents take)
	Maintenance *Maintenance `json:"maintenance,omitzero"`
	// AuditKeep is v1.3's: the audit log's period in days (0: whole, a state v1.2's agents take)
	AuditKeep int `json:"audit_keep,omitzero"`
	// Networks are v1.4's (none: a state v1.3's agents take)
	Networks []Network `json:"networks,omitzero"`
	// Activity is v1.5's (nil: none, a state v1.4's agents take); its announced day is wmanager-sign's to set
	// (AnnouncedOn), whatever the draft has
	Activity *Activity `json:"activity,omitzero"`
}

// DraftOf is the draft of a state as it is: where the next one starts.
func DraftOf(s *State) StateDraft {
	secrets := slices.Sorted(maps.Keys(s.Secrets))
	if secrets == nil {
		secrets = []string{}
	}
	return StateDraft{Computers: s.Computers, Default: s.Default, DefaultNew: s.DefaultNew, Files: s.Files,
		Version: s.Version, Release: s.Release, Settings: s.Settings, Secrets: secrets, People: s.People, Actions: s.Actions,
		Maintenance: s.Maintenance, AuditKeep: s.AuditKeep, Networks: s.Networks, Activity: s.Activity}
}

// Filled is the draft with every list and map it lacks made empty, as a state writes them.
func (d StateDraft) Filled() StateDraft {
	if d.Computers == nil {
		d.Computers = []Computer{}
	}
	for i := range d.Computers {
		if d.Computers[i].Groups == nil {
			d.Computers[i].Groups = []string{}
		}
	}
	if d.Default == nil {
		d.Default = []string{}
	}
	if d.DefaultNew == nil {
		d.DefaultNew = []string{}
	}
	if d.Files == nil {
		d.Files = map[string]string{}
	}
	if d.Version.Files == nil {
		d.Version.Files = map[string]string{}
	}
	if d.Version.Groups == nil {
		d.Version.Groups = map[string]GroupVersion{}
	}
	// The secrets in order, as a state's draft has them (DraftOf): their order means nothing
	d.Secrets = slices.Sorted(slices.Values(d.Secrets))
	if d.Secrets == nil {
		d.Secrets = []string{}
	}
	if d.People == nil {
		d.People = []Person{}
	}
	if d.Actions == nil {
		d.Actions = []Action{}
	}
	for i := range d.Actions {
		if d.Actions[i].Groups == nil {
			d.Actions[i].Groups = []string{}
		}
		if d.Actions[i].Params == nil {
			d.Actions[i].Params = []ActionParam{}
		}
		if len(d.Actions[i].Targets) == 0 { // none written out: a state v1.3's agents take
			d.Actions[i].Targets = nil
		}
	}
	if len(d.Networks) == 0 {
		d.Networks = nil
	}
	for i := range d.Networks {
		if d.Networks[i].SNMP == nil {
			d.Networks[i].SNMP = []string{}
		}
	}
	if d.Maintenance != nil {
		m := *d.Maintenance
		if m.Windows == nil {
			m.Windows = map[string]Window{}
		}
		d.Maintenance = &m
	}
	if d.Activity != nil {
		a := *d.Activity
		if a.Notice == nil {
			a.Notice = []ActivityNotice{}
		}
		if a.LeftOut == nil {
			a.LeftOut = []string{}
		}
		d.Activity = &a
	}
	return d
}

// Check checks a draft as ParseState checks the state made from it, but for what wmanager-sign sets itself, for a
// release and a version not named yet (the panel's draft starts with those of the agent the server has, which it
// may lack: a draft can be saved before it can be signed), and for what only the admin list tells (that no person
// has an administrator's key or name, which VerifyState checks).
func (d StateDraft) Check() error {
	d = d.Filled()
	zero := strings.Repeat("0", 64)
	st := State{Format: Format, Type: TypeState, SignedAt: time.Unix(1, 0).UTC(), Company: zero, Admins: 1, Serial: 1,
		Server: "https://wmanager.invalid", Release: d.Release, Computers: d.Computers, Default: d.Default,
		DefaultNew: d.DefaultNew, Files: d.Files, Version: d.Version, Settings: d.Settings, Secrets: map[string]string{},
		People: d.People, Actions: d.Actions, Maintenance: d.Maintenance, AuditKeep: d.AuditKeep, Networks: d.Networks,
		Activity: d.Activity}
	if a := st.Activity; a != nil {
		// Its announced day is wmanager-sign's: the start's 14 days are checked there, against its own clock
		c := *a
		c.Announced = ""
		if start, ok := ParseDay(c.Start); c.On && ok {
			c.Announced = start.AddDate(0, 0, -ActivityNoticeDays).Format(DayLayout)
		}
		st.Activity = &c
	}
	if st.Release == "" {
		st.Release = zero
	}
	if st.Version.Name == "" {
		st.Version.Name = "v0.0.0"
	}
	for _, n := range d.Secrets {
		if _, ok := st.Secrets[n]; ok {
			return bad("state: secret %q twice", clip(n))
		}
		st.Secrets[n] = zero
	}
	raw, err := Marshal(st)
	if err != nil {
		return bad("state: %v", err)
	}
	_, err = ParseState(raw)
	return err
}

// FilesOf is the files a computer of the view gets, by path: those of its groups (groups/<group>/..., the group
// regardless of case, as the computers' folders are) and, for a computer the state lists, the common package list
// (choco-reqs.txt). What the server serves a computer, and what the agent fetches and writes, is this.
func (s *State) FilesOf(v View) map[string]string {
	out := map[string]string{}
	groups := map[string]bool{}
	for _, g := range v.Groups {
		groups[strings.ToLower(g)] = true
	}
	for p, h := range s.Files {
		lower := strings.ToLower(p)
		if v.Listed && lower == "choco-reqs.txt" {
			out[p] = h
			continue
		}
		rest, ok := strings.CutPrefix(lower, "groups/")
		if !ok {
			continue
		}
		if g, _, ok := strings.Cut(rest, "/"); ok && groups[g] {
			out[p] = h
		}
	}
	// The scripts of the actions approved in advance its groups may run
	for _, a := range s.Actions {
		if h, ok := s.Files[a.Script]; ok && a.MayRun(v.Groups) {
			out[a.Script] = h
		}
	}
	return out
}

// CheckGroupName checks a group's name as a state takes it.
func CheckGroupName(name string) error { return checkNames("a group's name", []string{name}, 1) }

package web

import (
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The single jobs in the panel (stage 5a, docs/architecture.md "Single jobs"): the company's jobs with how their runs
// stand, a job's runs with their output, and, for an administrator, a new job's draft, signed in wmanager-sign
// (which turns its groups into their computers from the state it verified, and shows the whole script).

// JobsPage is the company's jobs, and a new job's form.
type JobsPage struct {
	Company   accounts.Company
	IsAdmin   bool
	Jobs      []JobRow
	Computers []verify.Computer // of the newest state: what a job may name
	Groups    []string
	Secrets   []string
	Library   []library.Item // the library's scripts and jobs
	// Values are the library's items that take values (v1.3, 31a), with their rules, for the form's help
	Values []JobValueItem
	Error  string  // the form's
	Why    string  // what the error is about (a value's rule), or ""
	Saved  bool    // a draft just made: sign it in wmanager-sign
	Form   JobForm // as typed, after an error
}

// JobForm is the new job's form as typed.
type JobForm struct {
	Computers, Groups, Secrets []string
	Library, Script, RunAs     string
	Values                     string // a library item's values, one a line: name=value
	ValidHours, LimitMinutes   int
	StartAfter                 string
}

// JobValueItem is a library item that takes values: its rules, and its job's longest life (0: the form's).
type JobValueItem struct {
	Name  string
	Rules []verify.JobRule
	Life  time.Duration
}

// JobRow is a job as the list shows it.
type JobRow struct {
	Job    *verify.Job
	Counts map[string]int // runs by status
}

// JobPage is a job with its runs.
type JobPage struct {
	Company      accounts.Company
	Job          *verify.Job
	LimitMinutes int64
	Script       string // its text ("" when it isn't text)
	Runs         []JobRunRow
	Refresh      bool // a run waits or runs: the page reloads itself (Next: the reload's count)
	Next         int
	Stopped      bool // it reloaded itself MaxReloads times: no more (an open tab doesn't keep the session for days)
	IsAdmin      bool
	Stoppable    []JobRunRow // the runs a stop may still change (waiting or running), for an administrator's stop
	StopSaved    bool        // a stop's draft just made
	StopError    string
}

// MaxReloads is how many times a job's page reloads itself (10 minutes): then it says to reload it.
const MaxReloads = 120

// JobRunRow is a run with its computer's name, and its times and exit code as shown.
type JobRunRow struct {
	statements.RunInfo
	Name    string
	Started time.Time // zero: not yet
	Took    string    // e.g. 12.3 s; "" before its end
	Exit    string    // its exit code; "" without one
}

// The new job's bounds, as wmanager-sign's: valid up to 7 days, a limit up to a day.
const (
	jobMaxHours   = 7 * 24
	jobMaxMinutes = 24 * 60
)

func (s *Server) jobsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showJobs(w, r, ses, JobsPage{Saved: r.URL.Query().Get("saved") == "1",
		Form: JobForm{RunAs: "system", ValidHours: 24, LimitMinutes: 10}})
}

func (s *Server) showJobs(w http.ResponseWriter, r *http.Request, ses auth.Session, p JobsPage) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	p.Company, p.IsAdmin = c, c.Role == "admin"
	signed, err := statements.Jobs(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	counts, err := statements.RunCounts(r.Context(), s.Store, ses.AccountID, c.ID, s.Auth.Now())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	sc, err := statements.ScopeOf(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	for _, sj := range signed {
		if j, err := verify.ParseJob(sj.Statement); err == nil && slices.ContainsFunc(j.Computers, func(pc string) bool {
			return sc.May(statements.RightData, pc)
		}) {
			p.Jobs = append(p.Jobs, JobRow{Job: j, Counts: counts[j.ID]})
		}
	}
	slices.SortStableFunc(p.Jobs, func(a, b JobRow) int { return b.Job.SignedAt.Compare(a.Job.SignedAt) })
	if p.IsAdmin {
		if st, err := s.newestState(r, ses, c.ID); err != nil {
			s.internal(w, r, err)
			return
		} else if st != nil {
			p.Computers = slices.Clone(st.Computers)
			slices.SortFunc(p.Computers, func(a, b verify.Computer) int { return strings.Compare(a.Name, b.Name) })
			p.Groups = jobGroups(st)
			for name := range st.Secrets {
				p.Secrets = append(p.Secrets, name)
			}
			slices.Sort(p.Secrets)
		}
		for _, it := range library.Items() {
			if it.Kind == "script" || it.Kind == "job" || it.Kind == "once" {
				p.Library = append(p.Library, it)
			}
			if r, err := verify.ParseJobRules(it.Text); it.Kind == "once" && err == nil && len(r.Values) > 0 {
				p.Values = append(p.Values, JobValueItem{Name: it.Name, Rules: r.Values, Life: r.Life})
			}
		}
	}
	status := http.StatusOK
	if p.Error != "" {
		status = http.StatusBadRequest
	}
	s.render(w, r, status, "jobs", &ses, Page{Data: p})
}

// newestState is the company's newest state, parsed (nil when there is none).
func (s *Server) newestState(r *http.Request, ses auth.Session, company string) (*verify.State, error) {
	signed, err := statements.NewestState(r.Context(), s.Store, ses.AccountID, company)
	if err != nil || signed == nil {
		return nil, err
	}
	return verify.ParseState(signed.Statement)
}

// jobDraft makes a new job's draft from the form, for wmanager-sign.
func (s *Server) jobDraft(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if c.Role != "admin" {
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	f := JobForm{Computers: r.PostForm["computers"], Groups: r.PostForm["groups"], Secrets: r.PostForm["secrets"],
		Library: r.PostFormValue("library"), Script: r.PostFormValue("script"), RunAs: r.PostFormValue("run_as"),
		StartAfter: strings.TrimSpace(r.PostFormValue("start_after")), Values: r.PostFormValue("values")}
	f.ValidHours, _ = strconv.Atoi(r.PostFormValue("valid_hours"))
	f.LimitMinutes, _ = strconv.Atoi(r.PostFormValue("limit_minutes"))
	fail := func(key string) { s.showJobs(w, r, ses, JobsPage{Error: key, Form: f}) }
	st, err := s.newestState(r, ses, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if st == nil {
		fail("jobs.nostate")
		return
	}
	// What the state has: a computer, group or secret it doesn't is refused here too (wmanager-sign refuses it); a
	// group, as wmanager-sign turns it into computers (jobGroups)
	known := map[string]bool{}
	for _, pc := range st.Computers {
		known[pc.ID] = true
	}
	for _, id := range f.Computers {
		if !known[id] {
			fail("jobs.badcomputer")
			return
		}
	}
	views := jobViews(st)
	for _, g := range f.Groups {
		if len(jobComputers(st, views, nil, []string{g})) == 0 {
			fail("jobs.badcomputer")
			return
		}
	}
	if len(f.Computers)+len(f.Groups) == 0 {
		fail("jobs.nocomputers")
		return
	}
	for _, n := range f.Secrets {
		if _, ok := st.Secrets[n]; !ok {
			fail("jobs.badsecret")
			return
		}
	}
	if f.RunAs != "system" && f.RunAs != "user" {
		fail("jobs.badrunas")
		return
	}
	if f.ValidHours < 1 || f.ValidHours > jobMaxHours || f.LimitMinutes < 1 || f.LimitMinutes > jobMaxMinutes {
		fail("jobs.badtimes")
		return
	}
	var start time.Time
	if f.StartAfter != "" {
		if start, err = time.Parse("2006-01-02T15:04", f.StartAfter); err != nil {
			fail("jobs.badtimes")
			return
		}
		if !start.Before(s.Auth.Now().Add(time.Duration(f.ValidHours) * time.Hour)) {
			fail("jobs.badtimes")
			return
		}
	}
	// The script: the library's, as a group's copy is written, or the one typed (Windows' line ends)
	var text []byte
	var item string
	var values map[string]string
	validFor := time.Duration(f.ValidHours) * time.Hour // a library item's life may shorten it
	switch {
	case f.Library != "":
		it, ok := library.Find(f.Library)
		if !ok || (it.Kind != "script" && it.Kind != "job" && it.Kind != "once") {
			fail("jobs.badscript")
			return
		}
		if it.Kind == "once" && f.RunAs != "system" { // a single job of the library's is made for SYSTEM
			fail("jobs.badrunas")
			return
		}
		text = it.Text
		// An item that takes values (v1.3, 31a): checked as wmanager-sign and the computers check them, for computers
		// whose agents take it; valid no longer than its script allows
		rules, err := verify.ParseJobRules(it.Text)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		if rules.Life > 0 && time.Duration(f.ValidHours)*time.Hour > rules.Life {
			validFor = rules.Life
		}
		// The reset names its item too, without values: the server marks the computer by it (v1.3, 31)
		if it.Kind == "once" && (len(rules.Values) > 0 || it.Name == statements.ResetItem) {
			values, ok = parseJobValues(f.Values)
			now := s.Auth.Now()
			if !ok {
				fail("jobs.badvalues")
				return
			}
			if err := verify.CheckJobScript(&verify.Job{Item: it.Name, Values: values, RunAs: "system", SignedAt: now,
				Expires: now.Add(validFor)}, it.Text); err != nil {
				s.showJobs(w, r, ses, JobsPage{Error: "jobs.badvalues", Why: strings.TrimPrefix(err.Error(), verify.ErrStatement.Error()+": "), Form: f})
				return
			}
			item = it.Name
			old, err := s.oldAgents(r, ses, c.ID, st, f)
			if err != nil {
				s.internal(w, r, err)
				return
			}
			if old != "" {
				s.showJobs(w, r, ses, JobsPage{Error: "jobs.oldagent", Why: old, Form: f})
				return
			}
		}
	case strings.TrimSpace(f.Script) != "":
		text = []byte(strings.ReplaceAll(strings.ReplaceAll(f.Script, "\r\n", "\n"), "\n", "\r\n"))
	default:
		fail("jobs.noscript")
		return
	}
	if item == "" && strings.TrimSpace(f.Values) != "" { // values only to an item that takes them
		fail("jobs.badvalues")
		return
	}
	hash, err := statements.PutFile(r.Context(), s.Store, ses.AccountID, c.ID, text)
	switch {
	case errors.Is(err, statements.ErrTooLarge):
		fail("jobs.scripttoolarge")
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	draft := map[string]any{"computers": nonNil(f.Computers), "groups": nonNil(f.Groups), "script": hex.EncodeToString(hash[:]),
		"run_as": f.RunAs, "secrets": nonNil(f.Secrets), "valid_for": int64(validFor / time.Second), "limit": f.LimitMinutes * 60}
	if !start.IsZero() {
		draft["start_after"] = start.UTC()
	}
	if item != "" {
		draft["item"] = item
	}
	if len(values) > 0 { // none for the reset's (a job's values are never empty)
		draft["values"] = values
	}
	body, err := json.Marshal(draft)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	switch _, err := statements.SaveDraft(r.Context(), s.Store, ses.AccountID, c.ID, verify.TypeJob, body); {
	case errors.Is(err, statements.ErrTooMany):
		fail("jobs.toomany")
	case errors.Is(err, statements.ErrNotAdmin), errors.Is(err, statements.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/jobs?saved=1", http.StatusSeeOther)
	}
}

func nonNil(xs []string) []string {
	if xs == nil {
		return []string{}
	}
	return xs
}

func (s *Server) jobPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	signed, err := statements.Job(r.Context(), s.Store, ses.AccountID, c.ID, r.PathValue("job"))
	if errors.Is(err, statements.ErrNoJob) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	j, err := verify.ParseJob(signed.Statement)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p := JobPage{Company: c, Job: j, LimitMinutes: j.Limit / 60, IsAdmin: c.Role == "admin",
		StopSaved: r.URL.Query().Get("stopsaved") == "1", StopError: r.URL.Query().Get("stoperror")}
	reloads, _ := strconv.Atoi(r.URL.Query().Get("r"))
	if h, err := hex.DecodeString(j.Script); err == nil && len(h) == 32 {
		if text, err := statements.File(r.Context(), s.Store, ses.AccountID, c.ID, [32]byte(h)); err == nil && utf8.Valid(text) {
			p.Script = strings.TrimPrefix(string(text), "\ufeff")
		}
	}
	runs, err := statements.Runs(r.Context(), s.Store, ses.AccountID, c.ID, j.ID, s.Auth.Now())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	names := map[string]string{}
	if list, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID); err == nil {
		for _, pc := range list {
			names[pc.ID] = pc.Name
		}
	}
	sc, err := statements.ScopeOf(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	// A person: the runs on the computers of their units with the right "data"; a job with none isn't theirs to see
	runs = slices.DeleteFunc(runs, func(ru statements.RunInfo) bool { return !sc.May(statements.RightData, ru.Computer) })
	if !sc.All && len(runs) == 0 {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	for _, ru := range runs {
		row := JobRunRow{RunInfo: ru, Name: names[ru.Computer]}
		if ru.StartedAt != nil {
			row.Started = *ru.StartedAt
		}
		if ru.TookMs != nil && ru.EndedAt != nil {
			row.Took = strconv.FormatFloat(float64(*ru.TookMs)/1000, 'f', 1, 64) + " s"
		}
		if ru.ExitCode != nil {
			row.Exit = strconv.Itoa(*ru.ExitCode)
		}
		p.Runs = append(p.Runs, row)
		// Reloading while a run may still change: not past the job's expiry and time limit (a computer gone
		// silent leaves its run running)
		if (ru.Status == "waiting" || ru.Status == "running") && s.Auth.Now().Before(j.Expires.Add(time.Duration(j.Limit)*time.Second)) {
			p.Refresh = true
		}
	}
	slices.SortStableFunc(p.Runs, func(a, b JobRunRow) int { return strings.Compare(a.Name, b.Name) })
	for _, ru := range p.Runs {
		if ru.Status == "waiting" || ru.Status == "running" {
			p.Stoppable = append(p.Stoppable, ru)
		}
	}
	if p.StopError != "jobs.nostopcomputers" && p.StopError != "jobs.toomany" {
		p.StopError = ""
	}
	if p.Refresh && reloads >= MaxReloads {
		p.Refresh, p.Stopped = false, true
	}
	p.Next = reloads + 1
	s.render(w, r, http.StatusOK, "job", &ses, Page{Data: p})
}

// jobStop makes a stop's draft of the job for the computers chosen (those its runs wait or run on), for
// wmanager-sign: a job running is ended only by a signed stop (killing a firmware update or a disk change midway
// does harm); one not started yet doesn't run.
func (s *Server) jobStop(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if c.Role != "admin" {
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	id := r.PathValue("job")
	runs, err := statements.Runs(r.Context(), s.Store, ses.AccountID, c.ID, id, s.Auth.Now())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if len(runs) == 0 {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	may := map[string]bool{}
	for _, ru := range runs {
		if ru.Status == "waiting" || ru.Status == "running" {
			may[ru.Computer] = true
		}
	}
	var chosen []string
	for _, pc := range r.PostForm["computers"] {
		if !may[pc] {
			s.fail(w, r, http.StatusBadRequest, "error.badinput")
			return
		}
		if !slices.Contains(chosen, pc) {
			chosen = append(chosen, pc)
		}
	}
	back := "/c/" + c.ID + "/jobs/" + id
	if len(chosen) == 0 {
		http.Redirect(w, r, back+"?stoperror=jobs.nostopcomputers", http.StatusSeeOther)
		return
	}
	body, err := json.Marshal(map[string]any{"job": id, "computers": chosen})
	if err != nil {
		s.internal(w, r, err)
		return
	}
	switch _, err := statements.SaveDraft(r.Context(), s.Store, ses.AccountID, c.ID, verify.TypeStop, body); {
	case errors.Is(err, statements.ErrTooMany):
		http.Redirect(w, r, back+"?stoperror=jobs.toomany", http.StatusSeeOther)
	case errors.Is(err, statements.ErrNotAdmin), errors.Is(err, statements.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, back+"?stopsaved=1", http.StatusSeeOther)
	}
}

// parseJobValues reads a library item's values as the form gives them: one a line, name=value (the spaces around
// each taken off; a name twice refused).
func parseJobValues(text string) (map[string]string, bool) {
	out := map[string]string{}
	for _, l := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(l) == "" {
			continue
		}
		k, v, ok := strings.Cut(l, "=")
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if _, twice := out[k]; !ok || k == "" || twice {
			return nil, false
		}
		out[k] = v
	}
	return out, true
}

// jobViews are the groups of each computer the state lists, as the state has them everywhere a group counts
// (verify.State.ViewOf): its default groups and its own.
func jobViews(st *verify.State) map[string][]string {
	views := map[string][]string{}
	for _, pc := range st.Computers {
		views[pc.ID] = st.ViewOf(pc.ID).Groups
	}
	return views
}

// jobGroups are the groups a job may name: those a computer the state lists is in (jobViews), a spelling each, as
// wmanager-sign compares them regardless of case.
func jobGroups(st *verify.State) []string {
	var out []string
	seen := map[string]bool{}
	for _, pc := range st.Computers {
		for _, g := range st.ViewOf(pc.ID).Groups {
			if k := strings.ToLower(g); !seen[k] {
				seen[k] = true
				out = append(out, g)
			}
		}
	}
	slices.SortFunc(out, func(a, b string) int { return strings.Compare(strings.ToLower(a), strings.ToLower(b)) })
	return out
}

// jobComputers are the computers of the state a job for those computers and groups runs on, as wmanager-sign turns
// its groups into computers when it signs it: those named, and those in a group by their default groups and their
// own (views, from jobViews), regardless of case.
func jobComputers(st *verify.State, views map[string][]string, ids, groups []string) []verify.Computer {
	var out []verify.Computer
	for _, pc := range st.Computers {
		if slices.Contains(ids, pc.ID) || slices.ContainsFunc(views[pc.ID], func(g string) bool {
			return slices.ContainsFunc(groups, func(h string) bool { return strings.EqualFold(g, h) })
		}) {
			out = append(out, pc)
		}
	}
	return out
}

// oldAgents are the computers a job would run on (those named, and the groups' in the newest state, as wmanager-sign
// has them: jobComputers) whose agents don't take a job with values (verify.JobValuesLevel), by name, or "".
func (s *Server) oldAgents(r *http.Request, ses auth.Session, companyID string, st *verify.State, f JobForm) (string, error) {
	want := map[string]string{}
	for _, pc := range jobComputers(st, jobViews(st), f.Computers, f.Groups) {
		want[pc.ID] = pc.Name
	}
	cs, err := computers.List(r.Context(), s.Store, ses.AccountID, companyID)
	if err != nil {
		return "", err
	}
	var old []string
	for _, c := range cs {
		if name, ok := want[c.ID]; ok {
			delete(want, c.ID)
			if c.StateLevel < verify.JobValuesLevel {
				old = append(old, name)
			}
		}
	}
	for _, name := range want { // not enrolled, or removed: none to take it
		old = append(old, name)
	}
	slices.Sort(old)
	return strings.Join(old, ", "), nil
}

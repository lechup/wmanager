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
	Error     string         // the form's
	Saved     bool           // a draft just made: sign it in wmanager-sign
	Form      JobForm        // as typed, after an error
}

// JobForm is the new job's form as typed.
type JobForm struct {
	Computers, Groups, Secrets []string
	Library, Script, RunAs     string
	ValidHours, LimitMinutes   int
	StartAfter                 string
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
			groups := map[string]bool{}
			for _, pc := range st.Computers {
				for _, g := range pc.Groups {
					groups[g] = true
				}
			}
			for g := range groups {
				p.Groups = append(p.Groups, g)
			}
			slices.Sort(p.Groups)
			for name := range st.Secrets {
				p.Secrets = append(p.Secrets, name)
			}
			slices.Sort(p.Secrets)
		}
		for _, it := range library.Items() {
			if it.Kind == "script" || it.Kind == "job" || it.Kind == "once" {
				p.Library = append(p.Library, it)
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
		StartAfter: strings.TrimSpace(r.PostFormValue("start_after"))}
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
	// What the state has: a computer, group or secret it doesn't is refused here too (wmanager-sign refuses it)
	known := map[string]bool{}
	groups := map[string]bool{}
	for _, pc := range st.Computers {
		known[pc.ID] = true
		for _, g := range pc.Groups {
			groups[g] = true
		}
	}
	for _, id := range f.Computers {
		if !known[id] {
			fail("jobs.badcomputer")
			return
		}
	}
	for _, g := range f.Groups {
		if !groups[g] {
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
	case strings.TrimSpace(f.Script) != "":
		text = []byte(strings.ReplaceAll(strings.ReplaceAll(f.Script, "\r\n", "\n"), "\n", "\r\n"))
	default:
		fail("jobs.noscript")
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
		"run_as": f.RunAs, "secrets": nonNil(f.Secrets), "valid_for": f.ValidHours * 3600, "limit": f.LimitMinutes * 60}
	if !start.IsZero() {
		draft["start_after"] = start.UTC()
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

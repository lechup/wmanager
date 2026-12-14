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

	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// An employee leaving, from their page (v1.3, requirement 31b; docs/employees.md "The panel"): the date, then
// employee-leave on each computer with their account, drafted together for wmanager-sign, the employee marked as
// left. The page shows how the leave stands on each computer; a copy that didn't end (failed, expired, refused,
// stopped) is drafted again for the computers it didn't end on, to the same folders (the same date).

// The library's item of a leave, and the secrets of its share's login (its job names them when the state has both).
const (
	leaveItem         = "employee-leave"
	leaversShareUser  = "LeaversShareUser"
	leaversSharePass  = "LeaversSharePassword"
	leaveLimitSeconds = jobMaxMinutes * 60 // a copy may last: one cut short is gone on with by the next job
)

// LeaveRow is a computer with the employee's account, and how the leave stands there.
type LeaveRow struct {
	records.Account
	InState bool                    // the newest state has the computer: a job may name it
	Run     *statements.EmployeeRun // the newest employee-leave run for the employee there; nil for none
}

// Pending is a computer a leave's job is drafted for: in the state, with no run, or one that ended without its copy.
func (r LeaveRow) Pending() bool {
	return r.InState && (r.Run == nil || (r.Run.Ended() && !r.Run.Succeeded()))
}

// LeaveInfo is what the employee's page shows of their leave.
type LeaveInfo struct {
	Share   string     // the company's share for the leavers' profiles ("": the profiles aren't copied)
	Secrets int        // how many of its login's two secrets the newest state has
	Rows    []LeaveRow // the computers with the employee's account
	Pending int        // the computers a leave's job is drafted for
	Started bool       // a leave's job ran on one of them
	Done    bool       // the leave's copy ended on every computer
	Drafted string     // drafts just made: how many
	Today   string     // the form's date when none is set
	Error   string     // a key of the panel's texts
	Why     string     // what the error is about
}

// leaveOf is the employee's leave as their page shows it, and the newest state (nil for none).
func (s *Server) leaveOf(r *http.Request, ses auth.Session, c accounts.Company, e records.Employee, accts []records.Account) (*LeaveInfo, *verify.State, error) {
	info := &LeaveInfo{Today: s.Auth.Now().UTC().Format("2006-01-02")} // the records' dates are UTC's
	var err error
	if info.Share, err = records.LeaversShare(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
		return nil, nil, err
	}
	st, err := s.newestState(r, ses, c.ID)
	if err != nil {
		return nil, nil, err
	}
	runs, err := statements.EmployeeRuns(r.Context(), s.Store, ses.AccountID, c.ID, strings.ReplaceAll(e.ID, "-", ""), leaveItem, s.Auth.Now())
	if err != nil {
		return nil, nil, err
	}
	inState := map[string]bool{}
	if st != nil {
		for _, pc := range st.Computers {
			inState[pc.ID] = true
		}
		for _, n := range []string{leaversShareUser, leaversSharePass} {
			if st.Secrets[n] != "" {
				info.Secrets++
			}
		}
	}
	done := 0
	for _, a := range accts {
		row := LeaveRow{Account: a, InState: inState[a.ComputerID]}
		if run, ok := runs[a.ComputerID]; ok {
			row.Run = &run
			info.Started = true
			if run.Succeeded() {
				done++
			}
		}
		if row.Pending() {
			info.Pending++
		}
		info.Rows = append(info.Rows, row)
	}
	info.Done = len(accts) > 0 && done == len(accts)
	return info, st, nil
}

// leaveEmployee drafts the employee's leave: employee-leave on each computer it is pending on, together, and marks
// them as left on the date (a leave's date stays: the copies' folders are named by it).
func (s *Server) leaveEmployee(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	e, _, err := records.EmployeeOf(r.Context(), s.Store, ses.AccountID, c.ID, r.PathValue("employee"))
	if s.refusal(w, r, err) {
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	fail := func(key, why string) { s.showEmployeeWith(w, r, ses, nil, nil, &LeaveInfo{Error: key, Why: why}) }
	when := e.Left
	if when == nil {
		if when, err = records.Date(r.PostFormValue("left")); err != nil || when == nil {
			fail("leave.baddate", "")
			return
		}
	}
	accts, err := records.AccountsOf(r.Context(), s.Store, ses.AccountID, c.ID, e.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	info, st, err := s.leaveOf(r, ses, c, e, accts)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	var pending []LeaveRow
	for _, row := range info.Rows {
		if row.Pending() {
			pending = append(pending, row)
		}
	}
	// The jobs first, checked as wmanager-sign and the computers check them: none is made when one can't be
	var bodies []statements.NewDraft
	if len(pending) > 0 {
		if bodies, err = s.leaveDrafts(r, ses, c, e, *when, info, st, pending); err != nil {
			var bad leaveError
			if errors.As(err, &bad) {
				fail(bad.key, bad.why)
				return
			}
			s.internal(w, r, err)
			return
		}
	}
	// Marked as left on the date (it checks it against the joining's)
	if e.Left == nil {
		e.Left = when
		admins, err := s.adminAccountsOf(r, ses, c.ID)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		if _, err := records.SaveEmployee(r.Context(), s.Store, ses.AccountID, c.ID, e, admins, s.Auth.Now()); err != nil {
			var bad *records.BadError
			switch {
			case s.refusal(w, r, err):
			case errors.As(err, &bad): // before the joining
				fail("leave.baddate", "")
			default:
				s.internal(w, r, err)
			}
			return
		}
	}
	if len(bodies) > 0 {
		switch _, err := statements.SaveDrafts(r.Context(), s.Store, ses.AccountID, c.ID, bodies); {
		case errors.Is(err, statements.ErrTooMany):
			fail("jobs.toomany", "")
			return
		case s.refusal(w, r, err):
			return
		case err != nil:
			s.internal(w, r, err)
			return
		}
	}
	http.Redirect(w, r, "/c/"+c.ID+"/employee/"+e.ID+"?leave="+strconv.Itoa(len(bodies))+"#leave", http.StatusSeeOther)
}

// leaveError is a leave that can't be drafted: a key of the panel's texts, and what it is about.
type leaveError struct{ key, why string }

func (e leaveError) Error() string { return e.key + ": " + e.why }

// leaveDrafts are employee-leave's jobs for the pending computers, one each (an account's name may differ between
// them), checked against the item's rules, for agents that take values.
func (s *Server) leaveDrafts(r *http.Request, ses auth.Session, c accounts.Company, e records.Employee, when time.Time,
	info *LeaveInfo, st *verify.State, pending []LeaveRow) ([]statements.NewDraft, error) {
	if st == nil {
		return nil, leaveError{"jobs.nostate", ""}
	}
	it, ok := library.Find(leaveItem)
	if !ok {
		return nil, errors.New("web: the library has no " + leaveItem)
	}
	rules, err := verify.ParseJobRules(it.Text)
	if err != nil {
		return nil, err
	}
	ids := make([]string, len(pending))
	for i, row := range pending {
		ids[i] = row.ComputerID
	}
	old, err := s.oldAgents(r, ses, c.ID, st, JobForm{Computers: ids})
	if err != nil {
		return nil, err
	}
	if old != "" {
		return nil, leaveError{"jobs.oldagent", old}
	}
	secrets := []string{}
	if info.Share != "" && info.Secrets == 2 {
		secrets = []string{leaversShareUser, leaversSharePass}
	}
	hash, err := statements.PutFile(r.Context(), s.Store, ses.AccountID, c.ID, it.Text)
	if err != nil {
		return nil, err
	}
	now := s.Auth.Now()
	var out []statements.NewDraft
	for _, row := range pending {
		values := map[string]string{"employee": strings.ReplaceAll(e.ID, "-", ""), "account": row.Name, "share": info.Share,
			"leave_date": when.Format("2006-01-02")}
		if err := verify.CheckJobScript(&verify.Job{Item: it.Name, Values: values, RunAs: "system", SignedAt: now,
			Expires: now.Add(rules.Life)}, it.Text); err != nil {
			return nil, leaveError{"jobs.badvalues", row.ComputerName + ": " + strings.TrimPrefix(err.Error(), verify.ErrStatement.Error()+": ")}
		}
		body, err := json.Marshal(map[string]any{"computers": []string{row.ComputerID}, "groups": []string{},
			"script": hex.EncodeToString(hash[:]), "run_as": "system", "secrets": slices.Clone(secrets),
			"valid_for": int64(rules.Life / time.Second), "limit": leaveLimitSeconds, "item": it.Name, "values": values})
		if err != nil {
			return nil, err
		}
		out = append(out, statements.NewDraft{Type: verify.TypeJob, Body: body})
	}
	return out, nil
}

// saveLeaversShare sets the company's share for the leavers' profiles, checked by employee-leave's rule.
func (s *Server) saveLeaversShare(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	share := strings.TrimSpace(r.PostFormValue("share"))
	it, ok := library.Find(leaveItem)
	if !ok {
		s.internal(w, r, errors.New("web: the library has no "+leaveItem))
		return
	}
	rules, err := verify.ParseJobRules(it.Text)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	i := slices.IndexFunc(rules.Values, func(v verify.JobRule) bool { return v.Name == "share" })
	if i < 0 || len(share) > records.MaxLeaversShare || rules.Values[i].Check(share) != nil {
		s.showEmployeesWith(w, r, ses, nil, "leave.badshare")
		return
	}
	err = records.SetLeaversShare(r.Context(), s.Store, ses.AccountID, c.ID, share)
	if s.refusal(w, r, err) {
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	http.Redirect(w, r, "/c/"+c.ID+"/employees?done=share#leavers", http.StatusSeeOther)
}

package web

import (
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// An employee leaving, from their page (v1.3, requirement 31b; docs/employees.md "Leaving, from the panel"): the
// date, then employee-leave on each computer and account of theirs, drafted together for wmanager-sign, the
// employee marked as left in the same transaction. The page shows how the leave stands on each computer and account;
// where it didn't finish (failed, expired, refused, stopped) it is drafted again, with the leave's own date (the
// records refuse another once it started), so the copy goes on in the same folder of the company's share. A leave's
// draft waiting for wmanager-sign isn't drafted again (its key: the item, the employee, the computer, the account).

// The library's item of a leave, and the secrets of its share's login (its job names them when the state has both).
const (
	leaveItem         = records.LeaveItem
	leaversShareUser  = "LeaversShareUser"
	leaversSharePass  = "LeaversSharePassword"
	leaveLimitSeconds = jobMaxMinutes * 60 // a copy may last: one cut short is gone on with by the next job
)

// leaveKey is the key of a leave's draft for the employee (32 hex digits) on a computer and account.
func leaveKey(employee, computer, account string) string {
	return records.LeaveKeyPrefix(employee) + computer + ":" + strings.ToLower(account)
}

// LeaveRow is a computer and account of the employee's, and how the leave stands there.
type LeaveRow struct {
	records.Account
	InState bool                    // the newest state has the computer: a job may name it
	Drafted bool                    // a leave's draft for it waits for wmanager-sign
	Run     *statements.EmployeeRun // the newest employee-leave run for it; nil for none
}

// Pending is a computer and account a leave's job is drafted for: in the state, no draft waiting, and no run or one
// that ended without finishing.
func (r LeaveRow) Pending() bool {
	return r.InState && !r.Drafted && (r.Run == nil || (r.Run.Ended() && !r.Run.Succeeded()))
}

// LeaveInfo is what the employee's page shows of their leave.
type LeaveInfo struct {
	Share   string     // the company's share for the leavers' profiles ("": the profiles aren't copied)
	Secrets int        // how many of its login's two secrets the newest state has
	Rows    []LeaveRow // the computers and accounts of the employee's
	Pending int        // those a leave's job is drafted for
	Waiting int        // those whose leave's draft waits for wmanager-sign
	Started bool       // a leave's job ran, or waits to be signed, on one of them
	Done    bool       // the leave finished on every one
	Date    string     // the leave's date its runs name ("" for none)
	Drafted int        // drafts just made (-1: none just made)
	Today   string     // the form's date when none is set
	Error   string     // a key of the panel's texts
	Why     string     // what the error is about
}

// leaveOf is the employee's leave as their page shows it, and the newest state (nil for none).
func (s *Server) leaveOf(r *http.Request, ses auth.Session, c accounts.Company, e records.Employee, accts []records.Account) (*LeaveInfo, *verify.State, error) {
	info := &LeaveInfo{Today: s.Auth.Now().UTC().Format("2006-01-02"), Drafted: -1} // the records' dates are UTC's
	var err error
	if info.Share, err = records.LeaversShare(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
		return nil, nil, err
	}
	st, err := s.newestState(r, ses, c.ID)
	if err != nil {
		return nil, nil, err
	}
	emp := strings.ReplaceAll(e.ID, "-", "")
	runs, err := statements.EmployeeRuns(r.Context(), s.Store, ses.AccountID, c.ID, emp, leaveItem, s.Auth.Now())
	if err != nil {
		return nil, nil, err
	}
	keys, err := statements.WaitingOnce(r.Context(), s.Store, ses.AccountID, c.ID, records.LeaveKeyPrefix(emp))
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
		row := LeaveRow{Account: a, InState: inState[a.ComputerID], Drafted: slices.Contains(keys, leaveKey(emp, a.ComputerID, a.Name))}
		if run, ok := runs[statements.RunKey(a.ComputerID, a.Name)]; ok {
			row.Run = &run
			if run.Succeeded() {
				done++
			}
			if d := run.Values["leave_date"]; d != "" && (info.Date == "" || d < info.Date) {
				info.Date = d
			}
		}
		info.Started = info.Started || row.Run != nil || row.Drafted
		if row.Drafted {
			info.Waiting++
		}
		if row.Pending() {
			info.Pending++
		}
		info.Rows = append(info.Rows, row)
	}
	info.Done = len(accts) > 0 && done == len(accts)
	return info, st, nil
}

// leaveEmployee drafts the employee's leave: employee-leave on each computer and account it is pending on,
// together, the employee marked as left on the date in the same transaction (a leave's date stays: the copies'
// folders are named by it).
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
	// The date: the employee's, else the one their leave's runs name (the folders are named by it), else the form's
	when := e.Left
	if when == nil && info.Date != "" {
		when, _ = records.Date(info.Date)
	}
	if when == nil {
		if when, err = records.Date(r.PostFormValue("left")); err != nil || when == nil {
			fail("leave.baddate", "")
			return
		}
	}
	var pending []LeaveRow
	for _, row := range info.Rows {
		if row.Pending() {
			pending = append(pending, row)
		}
	}
	// The jobs first, checked as wmanager-sign and the computers check them: none is made when one can't be
	var drafts []statements.NewDraft
	if len(pending) > 0 {
		if drafts, err = s.leaveDrafts(r, ses, c, e, *when, info, st, pending); err != nil {
			var bad leaveError
			if errors.As(err, &bad) {
				fail(bad.key, bad.why)
				return
			}
			s.internal(w, r, err)
			return
		}
	}
	now := s.Auth.Now()
	_, err = statements.SaveDraftsWith(r.Context(), s.Store, ses.AccountID, c.ID, drafts, func(ctx context.Context, tx pgx.Tx) error {
		return records.MarkLeft(ctx, tx, ses.AccountID, c.ID, e.ID, *when, now)
	})
	var bad *records.BadError
	switch {
	case errors.Is(err, statements.ErrDrafted):
		fail("leave.waitingalready", "")
	case errors.Is(err, records.ErrLeftOther):
		fail("leave.leftother", "")
	case errors.As(err, &bad):
		fail("leave.baddate", "")
	case errors.Is(err, statements.ErrTooMany):
		fail("jobs.toomany", "")
	case s.refusal(w, r, err):
	case err != nil:
		s.internal(w, r, err)
	case len(drafts) == 0 && e.Left != nil: // nothing more to do: as it stands
		http.Redirect(w, r, "/c/"+c.ID+"/employee/"+e.ID+"#leave", http.StatusSeeOther)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/employee/"+e.ID+"?leave="+strconv.Itoa(len(drafts))+"#leave", http.StatusSeeOther)
	}
}

// leaveError is a leave that can't be drafted: a key of the panel's texts, and what it is about.
type leaveError struct{ key, why string }

func (e leaveError) Error() string { return e.key + ": " + e.why }

// leaveItemRules are employee-leave's item and its rules, its life as a job's (a day when it names none).
func leaveItemRules() (library.Item, time.Duration, error) {
	it, ok := library.Find(leaveItem)
	if !ok {
		return it, 0, errors.New("web: the library has no " + leaveItem)
	}
	rules, err := verify.ParseJobRules(it.Text)
	if err != nil {
		return it, 0, err
	}
	life := rules.Life
	if life <= 0 || life > 24*time.Hour {
		life = 24 * time.Hour
	}
	return it, life, nil
}

// checkLeaveValues checks a leave's values as wmanager-sign and the computers check them ("" when they pass).
func checkLeaveValues(it library.Item, life time.Duration, values map[string]string, now time.Time) string {
	err := verify.CheckJobScript(&verify.Job{Item: it.Name, Values: values, RunAs: "system", SignedAt: now, Expires: now.Add(life)}, it.Text)
	if err == nil {
		return ""
	}
	return strings.TrimPrefix(err.Error(), verify.ErrStatement.Error()+": ")
}

// leaveDrafts are employee-leave's jobs for the pending computers and accounts, one each (an account's name may
// differ between them), each with its key, checked against the item's rules, for agents that take values. The share
// is the company's now, as the page shows it and the state's login is for it.
func (s *Server) leaveDrafts(r *http.Request, ses auth.Session, c accounts.Company, e records.Employee, when time.Time,
	info *LeaveInfo, st *verify.State, pending []LeaveRow) ([]statements.NewDraft, error) {
	it, life, err := leaveItemRules()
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
	hash, err := statements.PutFile(r.Context(), s.Store, ses.AccountID, c.ID, it.Text)
	if err != nil {
		return nil, err
	}
	emp := strings.ReplaceAll(e.ID, "-", "")
	now := s.Auth.Now()
	var out []statements.NewDraft
	for _, row := range pending {
		share := info.Share
		secrets := []string{}
		if share != "" && info.Secrets == 2 {
			secrets = []string{leaversShareUser, leaversSharePass}
		}
		values := map[string]string{"employee": emp, "account": row.Name, "share": share, "leave_date": when.Format("2006-01-02")}
		if why := checkLeaveValues(it, life, values, now); why != "" {
			return nil, leaveError{"jobs.badvalues", row.ComputerName + ": " + why}
		}
		body, err := json.Marshal(map[string]any{"computers": []string{row.ComputerID}, "groups": []string{},
			"script": hex.EncodeToString(hash[:]), "run_as": "system", "secrets": secrets,
			"valid_for": int64(life / time.Second), "limit": leaveLimitSeconds, "item": it.Name, "values": values})
		if err != nil {
			return nil, err
		}
		out = append(out, statements.NewDraft{Type: verify.TypeJob, Body: body, Once: leaveKey(emp, row.ComputerID, row.Name)})
	}
	return out, nil
}

// saveLeaversShare sets the company's share for the leavers' profiles, checked as a leave's job checks it.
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
	it, life, err := leaveItemRules()
	if err != nil {
		s.internal(w, r, err)
		return
	}
	now := s.Auth.Now()
	if len(share) > records.MaxLeaversShare || checkLeaveValues(it, life, map[string]string{"employee": strings.Repeat("0", 32),
		"account": "a", "share": share, "leave_date": now.UTC().Format("2006-01-02")}, now) != "" {
		s.showEmployeesWith(w, r, ses, nil, "leave.badshare")
		return
	}
	err = records.SetLeaversShare(r.Context(), s.Store, ses.AccountID, c.ID, share, now)
	if s.refusal(w, r, err) {
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	http.Redirect(w, r, "/c/"+c.ID+"/employees?done=share#leavers", http.StatusSeeOther)
}

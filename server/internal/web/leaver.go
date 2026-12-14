package web

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// A leaver's computers, from their page (v1.3, requirement 31b; docs/employees.md "A leaver's computer, from the
// panel"): each reset, or given to another employee (that one's page: employee-join, and the leaver's account and
// profile removed when chosen). Decided 2026-12-14: either destroys the leaver's profile, so it is prepared only once
// their leave ended there with its copy done, or with the administrator's word that the profile goes without one; never
// while the leave still runs or waits to be signed there. A reset is refused while an employee who stays has an
// account on the computer: it would remove theirs too.

// resetItem is the library's item of a reset; removeItem the one removing a leaver's account.
const (
	resetItem  = "reset"
	removeItem = "employee-remove"
)

// resetKey and removeKey are the keys of a reset's draft for a computer, and of employee-remove's for a leaver's
// account there: one of each waits at a time.
func resetKey(computer string) string { return resetItem + ":" + computer }
func removeKey(employee, computer, account string) string {
	return removeItem + ":" + employee + ":" + computer + ":" + strings.ToLower(account)
}

// LeaverComputer is a computer of the leaver's, and how their leave stands there.
type LeaverComputer struct {
	ID, Name string
	Accounts []string // the leaver's accounts there
	InState  bool
	Busy     bool     // a leave's run there hasn't ended, or its draft waits
	Copied   bool     // the leave finished on each of their accounts there, its profile copied to a share
	Others   []string // employees who stay with an account there ("name (account)")
	Joining  int      // employee-join or employee-adopt jobs for it waiting (drafted, run not ended, or not inventoried yet)
	// Others who left with an account there too ("name (account)"), which a reset removes as well: their leave there
	// running or waiting, or finished with each profile copied
	Leavers                    []string
	LeaversBusy, LeaversCopied bool
	Waiting                    bool // a reset is pending: drafted, its run not ended, or the computer marked as being reset
}

// AfterInfo is what a leaver's page shows of their computers.
type AfterInfo struct {
	Computers []LeaverComputer
	Employees []records.Employee // those who stay, to give a computer to
	Drafted   bool               // a reset just drafted
	Error     string
	Why       string
}

// leaverComputers are the leaver's computers as their leave's rows tell them, by name.
func (s *Server) leaverComputers(r *http.Request, ses auth.Session, c accounts.Company, e records.Employee, leave *LeaveInfo) ([]LeaverComputer, error) {
	var out []LeaverComputer
	for _, row := range leave.Rows {
		i := slices.IndexFunc(out, func(lc LeaverComputer) bool { return lc.ID == row.ComputerID })
		if i < 0 {
			out = append(out, LeaverComputer{ID: row.ComputerID, Name: row.ComputerName, InState: row.InState, Copied: true})
			i = len(out) - 1
		}
		lc := &out[i]
		lc.Accounts = append(lc.Accounts, row.Name)
		lc.Busy = lc.Busy || row.Drafted || (row.Run != nil && !row.Run.Ended())
		lc.Copied = lc.Copied && row.Run != nil && row.Run.Succeeded() && row.Run.Values["share"] != ""
	}
	now := s.Auth.Now()
	leaves := map[string]*LeaveInfo{} // other leavers' leaves, read once
	for i := range out {
		lc := &out[i]
		lc.LeaversCopied = true
		var err error
		if lc.Waiting, err = statements.Resetting(r.Context(), s.Store, ses.AccountID, c.ID, lc.ID, now); err != nil {
			return nil, err
		}
		if lc.Joining, err = statements.Joining(r.Context(), s.Store, ses.AccountID, c.ID, lc.ID, now); err != nil {
			return nil, err
		}
		holders, err := records.AccountsOn(r.Context(), s.Store, ses.AccountID, c.ID, lc.ID)
		if err != nil {
			return nil, err
		}
		for _, h := range holders {
			switch {
			case h.EmployeeID == e.ID:
			case !h.Left:
				lc.Others = append(lc.Others, h.EmployeeName+" ("+h.Name+")")
			default:
				lc.Leavers = append(lc.Leavers, h.EmployeeName+" ("+h.Name+")")
				leave, ok := leaves[h.EmployeeID]
				if !ok {
					if leave, err = s.leaveOfID(r, ses, c, h.EmployeeID); err != nil {
						return nil, err
					}
					leaves[h.EmployeeID] = leave
				}
				// Their leave's row of this account here (none: not copied)
				j := slices.IndexFunc(leave.Rows, func(row LeaveRow) bool {
					return row.ComputerID == lc.ID && strings.EqualFold(row.Name, h.Name)
				})
				if j < 0 {
					lc.LeaversCopied = false
					continue
				}
				row := leave.Rows[j]
				lc.LeaversBusy = lc.LeaversBusy || row.Drafted || (row.Run != nil && !row.Run.Ended())
				lc.LeaversCopied = lc.LeaversCopied && row.Run != nil && row.Run.Succeeded() && row.Run.Values["share"] != ""
			}
		}
	}
	return out, nil
}

// leaveOfID is an employee's leave, by their id.
func (s *Server) leaveOfID(r *http.Request, ses auth.Session, c accounts.Company, id string) (*LeaveInfo, error) {
	e, _, err := records.EmployeeOf(r.Context(), s.Store, ses.AccountID, c.ID, id)
	if err != nil {
		return nil, err
	}
	accts, err := records.AccountsOf(r.Context(), s.Store, ses.AccountID, c.ID, e.ID)
	if err != nil {
		return nil, err
	}
	leave, _, err := s.leaveOf(r, ses, c, e, accts)
	return leave, err
}

// afterOf is what a leaver's page shows of their computers (nil for one who hasn't left, or has none).
func (s *Server) afterOf(r *http.Request, ses auth.Session, c accounts.Company, e records.Employee, leave *LeaveInfo) (*AfterInfo, error) {
	if e.Left == nil || leave == nil || len(leave.Rows) == 0 {
		return nil, nil
	}
	pcs, err := s.leaverComputers(r, ses, c, e, leave)
	if err != nil {
		return nil, err
	}
	all, err := records.Employees(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		return nil, err
	}
	info := &AfterInfo{Computers: pcs, Drafted: r.URL.Query().Get("reset") == "1"}
	for _, x := range all {
		if x.Left == nil {
			info.Employees = append(info.Employees, x)
		}
	}
	return info, nil
}

// leaverState is an employee and, when they left, their computers.
func (s *Server) leaverState(r *http.Request, ses auth.Session, c accounts.Company, id string) (records.Employee, []LeaverComputer, error) {
	e, _, err := records.EmployeeOf(r.Context(), s.Store, ses.AccountID, c.ID, id)
	if err != nil || e.Left == nil {
		return e, nil, err
	}
	accts, err := records.AccountsOf(r.Context(), s.Store, ses.AccountID, c.ID, e.ID)
	if err != nil {
		return e, nil, err
	}
	leave, _, err := s.leaveOf(r, ses, c, e, accts)
	if err != nil {
		return e, nil, err
	}
	pcs, err := s.leaverComputers(r, ses, c, e, leave)
	return e, pcs, err
}

// destroyRefusal is why a leaver's profile on a computer can't go yet ("" when it can): their leave still runs or
// waits there, or its copy didn't finish and nobody said the profile goes without one.
func destroyRefusal(lc LeaverComputer, nocopy bool) string {
	switch {
	case lc.Busy:
		return "after.busyerr"
	case !lc.Copied && !nocopy:
		return "after.nocopyerr"
	}
	return ""
}

// resetComputer drafts a leaver's computer's reset.
func (s *Server) resetComputer(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	e, pcs, err := s.leaverState(r, ses, c, r.PathValue("employee"))
	if s.refusal(w, r, err) {
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	fail := func(key, why string) {
		s.showEmployeeWith(w, r, ses, nil, nil, nil, nil, nil, &AfterInfo{Error: key, Why: why})
	}
	if e.Left == nil {
		fail("after.notleaver", "")
		return
	}
	computer := r.PostFormValue("computer")
	i := slices.IndexFunc(pcs, func(lc LeaverComputer) bool { return lc.ID == computer })
	if i < 0 {
		fail("after.notyours", "")
		return
	}
	lc := pcs[i]
	if key := destroyRefusal(lc, r.PostFormValue("nocopy") == "on"); key != "" {
		fail(key, "")
		return
	}
	if lc.Waiting {
		fail("after.waitingalready", "")
		return
	}
	if len(lc.Others) > 0 {
		fail("after.otherserr", strings.Join(lc.Others, ", "))
		return
	}
	if lc.Joining > 0 {
		fail("after.joiningerr", "")
		return
	}
	// The other leavers' profiles there go too: the same rules
	if lc.LeaversBusy {
		fail("after.leaversbusyerr", strings.Join(lc.Leavers, ", "))
		return
	}
	if !lc.LeaversCopied && r.PostFormValue("nocopy") != "on" {
		fail("after.leaversnocopyerr", strings.Join(lc.Leavers, ", "))
		return
	}
	st, err := s.newestState(r, ses, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if st == nil || !slices.ContainsFunc(st.Computers, func(pc verify.Computer) bool { return pc.ID == computer }) {
		fail("give.notinstate", "")
		return
	}
	if old, err := s.oldAgents(r, ses, c.ID, st, JobForm{Computers: []string{computer}}); err != nil {
		s.internal(w, r, err)
		return
	} else if old != "" {
		fail("jobs.oldagent", old)
		return
	}
	it, life, err := itemRules(resetItem)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if why := checkItemValues(it, life, map[string]string{}, s.Auth.Now()); why != "" {
		fail("jobs.badvalues", why)
		return
	}
	hash, err := statements.PutFile(r.Context(), s.Store, ses.AccountID, c.ID, it.Text)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	body, err := itemJob(hash, it, life, computer, map[string]string{})
	if err != nil {
		s.internal(w, r, err)
		return
	}
	_, err = statements.SaveDrafts(r.Context(), s.Store, ses.AccountID, c.ID,
		[]statements.NewDraft{{Type: verify.TypeJob, Body: body, Once: resetKey(computer)}})
	switch {
	case errors.Is(err, statements.ErrDrafted):
		fail("after.waitingalready", "")
	case errors.Is(err, statements.ErrTooMany):
		fail("jobs.toomany", "")
	case errors.Is(err, statements.ErrNotAdmin), errors.Is(err, statements.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/employee/"+e.ID+"?reset=1#after", http.StatusSeeOther)
	}
}

// leaverRemoves are the drafts of employee-remove for a leaver's accounts on a computer, given to another
// employee; or a key of the panel's texts (and what it is about) why they can't be made.
func (s *Server) leaverRemoves(r *http.Request, ses auth.Session, c accounts.Company, from, computer string, nocopy bool,
	now time.Time) ([]statements.NewDraft, string, string, error) {
	l, pcs, err := s.leaverState(r, ses, c, from)
	if err != nil {
		return nil, "", "", err
	}
	if l.Left == nil {
		return nil, "after.notleaver", "", nil
	}
	i := slices.IndexFunc(pcs, func(lc LeaverComputer) bool { return lc.ID == computer })
	if i < 0 {
		return nil, "after.notyours", "", nil
	}
	if key := destroyRefusal(pcs[i], nocopy); key != "" {
		return nil, key, "", nil
	}
	it, life, err := itemRules(removeItem)
	if err != nil {
		return nil, "", "", err
	}
	hash, err := statements.PutFile(r.Context(), s.Store, ses.AccountID, c.ID, it.Text)
	if err != nil {
		return nil, "", "", err
	}
	emp := strings.ReplaceAll(l.ID, "-", "")
	var out []statements.NewDraft
	for _, account := range pcs[i].Accounts {
		values := map[string]string{"employee": emp, "account": account}
		if why := checkItemValues(it, life, values, now); why != "" {
			return nil, "jobs.badvalues", why, nil
		}
		body, err := itemJob(hash, it, life, computer, values)
		if err != nil {
			return nil, "", "", err
		}
		out = append(out, statements.NewDraft{Type: verify.TypeJob, Body: body, Once: removeKey(emp, computer, account)})
	}
	return out, "", "", nil
}

// giveTo opens the page of the employee a leaver's computer goes to, at its give, the leaver named.
func (s *Server) giveTo(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	q := r.URL.Query()
	to, _, err := records.EmployeeOf(r.Context(), s.Store, ses.AccountID, c.ID, q.Get("to"))
	if s.refusal(w, r, err) {
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	http.Redirect(w, r, "/c/"+c.ID+"/employee/"+to.ID+"?give="+url.QueryEscape(q.Get("computer"))+"&from="+
		url.QueryEscape(r.PathValue("employee"))+"#give", http.StatusSeeOther)
}

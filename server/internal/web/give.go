package web

import (
	"context"
	"encoding/hex"
	"encoding/json/v2"
	"errors"
	"net/http"
	"net/url"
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

// A computer given to an employee, and an account of theirs adopted, from their page (v1.3, requirement 31b;
// docs/employees.md "Giving a computer, from the panel"). Giving drafts employee-join for the computer and, when the
// groups chosen differ from the computer's, the next state with them (the computer's groups set as chosen; refused
// while the next state has changes of its own not signed yet), together for wmanager-sign; the computer's record
// names the employee as its holder when the box is checked (checked when the computer is free). Adopting drafts
// employee-adopt for each account chosen, together; the records stay. Decided 2026-12-14.

// The library's items, and what their jobs take.
const (
	joinItem         = "employee-join"
	adoptItem        = "employee-adopt"
	joinMinLength    = "12" // the computer's minimum password length, the plan's default (Windows' limit 14)
	employeeJobLimit = 600  // seconds: either job takes a few
)

// GiveComputer is a computer of the newest state, and who holds it by its record.
type GiveComputer struct {
	ID, Name string
	Holder   string // the employee holding it ("" for none)
	HolderID string
	Has      bool // the employee has an account there
}

// GiveGroup is a group of the newest state, checked when the chosen computer is in it; a default group every computer
// has (checked, not to change here).
type GiveGroup struct {
	Name    string
	Checked bool
	Default bool
}

// GiveFrom is the leaver a computer given comes from (v1.3, 31b-3), and how their leave stands on it: their
// accounts there can be removed with the give (employee-remove), with their profiles.
type GiveFrom struct {
	ID, Name string
	LeaverComputer
}

// GiveInfo is what the employee's page shows to give them a computer.
type GiveInfo struct {
	Computers []GiveComputer
	Chosen    *GiveComputer // the computer chosen (?give=), its groups and holder below
	Groups    []GiveGroup
	Holder    bool      // the holder's box checked: the computer is free, or theirs
	Waiting   []string  // the computers whose employee-join draft waits for wmanager-sign
	NoAccount bool      // their Windows account's name isn't one employee-join takes (or none)
	NoState   bool      // no state yet
	From      *GiveFrom // the leaver the chosen computer comes from (?from=), nil for none
	Drafted   int       // drafts just made (-1: none)
	Error     string    // a key of the panel's texts
	Why       string
}

// AdoptRow is a local account employee-adopt may take.
type AdoptRow struct {
	records.Account
	Value   string // the form's: the computer's id, ":", the account's name
	Checked bool   // named as the employee's account
	Drafted bool   // its employee-adopt draft waits for wmanager-sign
}

// AdoptInfo is what the employee's page shows to adopt an account of theirs.
type AdoptInfo struct {
	Rows    []AdoptRow
	Drafted int // drafts just made (-1: none)
	Error   string
	Why     string
}

// joinKey and adoptKey are the keys of employee-join's draft for the employee (32 hex digits) on a computer, and of
// employee-adopt's for an account there: one of each waits at a time.
func joinKey(employee, computer string) string { return joinItem + ":" + employee + ":" + computer }
func adoptKey(employee, computer, account string) string {
	return adoptItem + ":" + employee + ":" + computer + ":" + strings.ToLower(account)
}

// itemRules is a library item and its job's life (a day when it names none, at most a day).
func itemRules(name string) (library.Item, time.Duration, error) {
	it, ok := library.Find(name)
	if !ok {
		return it, 0, errors.New("web: the library has no " + name)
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

// checkItemValues checks a library job's values as wmanager-sign and the computers check them ("" when they pass).
func checkItemValues(it library.Item, life time.Duration, values map[string]string, now time.Time) string {
	err := verify.CheckJobScript(&verify.Job{Item: it.Name, Values: values, RunAs: "system", SignedAt: now, Expires: now.Add(life)}, it.Text)
	if err == nil {
		return ""
	}
	return strings.TrimPrefix(err.Error(), verify.ErrStatement.Error()+": ")
}

// joinValues are employee-join's values for the employee.
func joinValues(e records.Employee) map[string]string {
	return map[string]string{"employee": strings.ReplaceAll(e.ID, "-", ""), "account": e.Account, "full_name": e.Name,
		"min_length": joinMinLength}
}

// itemJob is a library job's draft for one computer, run as SYSTEM, its script kept by its hash.
func itemJob(hash [32]byte, it library.Item, life time.Duration, computer string, values map[string]string) ([]byte, error) {
	return json.Marshal(map[string]any{"computers": []string{computer}, "groups": []string{}, "script": hex.EncodeToString(hash[:]),
		"run_as": "system", "secrets": []string{}, "valid_for": int64(life / time.Second), "limit": employeeJobLimit,
		"item": it.Name, "values": values})
}

// joinOf is what the employee's page shows to give them a computer and adopt an account of theirs (nil, nil for one
// who left).
func (s *Server) joinOf(r *http.Request, ses auth.Session, c accounts.Company, e records.Employee, accts []records.Account) (*GiveInfo, *AdoptInfo, error) {
	if e.Left != nil {
		return nil, nil, nil
	}
	give, adopt := &GiveInfo{Drafted: -1}, &AdoptInfo{Drafted: -1}
	q := r.URL.Query()
	if n, err := strconv.Atoi(q.Get("given")); err == nil && n >= 0 {
		give.Drafted = n
	}
	if n, err := strconv.Atoi(q.Get("adopted")); err == nil && n >= 0 {
		adopt.Drafted = n
	}
	emp := strings.ReplaceAll(e.ID, "-", "")
	it, life, err := itemRules(joinItem)
	if err != nil {
		return nil, nil, err
	}
	give.NoAccount = checkItemValues(it, life, joinValues(e), s.Auth.Now()) != ""
	st, err := s.newestState(r, ses, c.ID)
	if err != nil {
		return nil, nil, err
	}
	if st == nil {
		give.NoState = true
	} else {
		recs, err := records.List(r.Context(), s.Store, ses.AccountID, c.ID, nil)
		if err != nil {
			return nil, nil, err
		}
		emps, err := records.Employees(r.Context(), s.Store, ses.AccountID, c.ID)
		if err != nil {
			return nil, nil, err
		}
		names := map[string]string{}
		for _, x := range emps {
			names[x.ID] = x.Name
		}
		holders := map[string]string{}
		for _, rec := range recs {
			if rec.ComputerID != "" && rec.EmployeeID != "" {
				holders[rec.ComputerID] = rec.EmployeeID
			}
		}
		keys, err := statements.WaitingOnce(r.Context(), s.Store, ses.AccountID, c.ID, joinItem+":"+emp+":")
		if err != nil {
			return nil, nil, err
		}
		chosen := q.Get("give")
		for _, pc := range st.Computers {
			gc := GiveComputer{ID: pc.ID, Name: pc.Name, HolderID: holders[pc.ID], Holder: names[holders[pc.ID]],
				Has: slices.ContainsFunc(accts, func(a records.Account) bool { return a.ComputerID == pc.ID })}
			give.Computers = append(give.Computers, gc)
			if slices.Contains(keys, joinKey(emp, pc.ID)) {
				give.Waiting = append(give.Waiting, pc.Name)
			}
			if pc.ID == chosen {
				give.Chosen = &gc
				give.Holder = gc.HolderID == "" || gc.HolderID == e.ID
				// Its groups as they will be: the next state's, which a give measures against
				groups := pc.Groups
				n, err := statements.NextState(r.Context(), s.Store, ses.AccountID, c.ID, s.draftDefaults())
				if err != nil {
					return nil, nil, err
				}
				if i := slices.IndexFunc(n.Draft.Computers, func(x verify.Computer) bool { return x.ID == pc.ID }); i >= 0 {
					groups = n.Draft.Computers[i].Groups
				}
				for _, g := range statements.Groups(verify.DraftOf(st)) {
					give.Groups = append(give.Groups, GiveGroup{Name: g.Name, Default: g.Default,
						Checked: g.Default || slices.ContainsFunc(groups, func(x string) bool { return strings.EqualFold(x, g.Name) })})
				}
				// From a leaver's page: their accounts there, to remove with it
				if from := q.Get("from"); from != "" {
					l, pcs, err := s.leaverState(r, ses, c, from)
					if err != nil && !errors.Is(err, records.ErrNotFound) {
						return nil, nil, err
					}
					if i := slices.IndexFunc(pcs, func(lc LeaverComputer) bool { return lc.ID == pc.ID }); err == nil && i >= 0 {
						give.From = &GiveFrom{ID: l.ID, Name: l.Name, LeaverComputer: pcs[i]}
					}
				}
			}
		}
	}
	// The computers of the newest state only (a job names them), never its administrator account (the job refuses it)
	if st == nil {
		return give, adopt, nil
	}
	ids := make([]string, len(st.Computers))
	for i, pc := range st.Computers {
		ids[i] = pc.ID
	}
	rows, err := records.Adoptable(r.Context(), s.Store, ses.AccountID, c.ID, e.Account, st.Settings.AdminAccount, ids)
	if err != nil {
		return nil, nil, err
	}
	keys, err := statements.WaitingOnce(r.Context(), s.Store, ses.AccountID, c.ID, adoptItem+":"+emp+":")
	if err != nil {
		return nil, nil, err
	}
	for _, a := range rows {
		adopt.Rows = append(adopt.Rows, AdoptRow{Account: a, Value: a.ComputerID + ":" + a.Name,
			Checked: e.Account != "" && strings.EqualFold(a.Name, e.Account), Drafted: slices.Contains(keys, adoptKey(emp, a.ComputerID, a.Name))})
	}
	return give, adopt, nil
}

// employeeAgain shows the employee's page again with a computer that can't be given, or an account that can't be
// adopted (part "give" or "adopt"): a key of the panel's texts, and what it is about.
func (s *Server) employeeAgain(w http.ResponseWriter, r *http.Request, ses auth.Session, part string, key, why string) {
	switch part {
	case "give":
		s.showEmployeeWith(w, r, ses, nil, nil, nil, &GiveInfo{Error: key, Why: why}, nil, nil, nil)
	default:
		s.showEmployeeWith(w, r, ses, nil, nil, nil, nil, &AdoptInfo{Error: key, Why: why}, nil, nil)
	}
}

// giveComputer drafts the employee's account on the computer (employee-join) and, when the groups chosen differ from
// the computer's, the next state with them, together; the computer's record names them as its holder when asked.
func (s *Server) giveComputer(w http.ResponseWriter, r *http.Request, ses auth.Session) {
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
	fail := func(key, why string) { s.employeeAgain(w, r, ses, "give", key, why) }
	if e.Left != nil {
		fail("give.left", "")
		return
	}
	computer, holder, chosen := r.PostFormValue("computer"), r.PostFormValue("holder") == "on", r.PostForm["groups"]
	st, err := s.newestState(r, ses, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	var pc *verify.Computer
	if st != nil {
		if i := slices.IndexFunc(st.Computers, func(x verify.Computer) bool { return x.ID == computer }); i >= 0 {
			pc = &st.Computers[i]
		}
	}
	if pc == nil {
		fail("give.notinstate", "")
		return
	}
	// A reset pending would remove the account made; a computer reset comes back as a new one
	if pending, reset, err := statements.Resetting(r.Context(), s.Store, ses.AccountID, c.ID, computer, s.Auth.Now()); err != nil {
		s.internal(w, r, err)
		return
	} else if pending {
		fail("give.resetting", "")
		return
	} else if reset {
		fail("give.wasreset", "")
		return
	}
	it, life, err := itemRules(joinItem)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	now := s.Auth.Now()
	values := joinValues(e)
	if why := checkItemValues(it, life, values, now); why != "" {
		fail("give.noaccount", why)
		return
	}
	if old, err := s.oldAgents(r, ses, c.ID, st, JobForm{Computers: []string{computer}}); err != nil {
		s.internal(w, r, err)
		return
	} else if old != "" {
		fail("jobs.oldagent", old)
		return
	}
	// The groups chosen, in the state's order, the default ones aside (every computer has them); as the next state
	// has them already: no state drafted
	var groups []string
	known := 0
	for _, g := range statements.Groups(verify.DraftOf(st)) {
		if slices.ContainsFunc(chosen, func(x string) bool { return strings.EqualFold(x, g.Name) }) {
			known++
			if !g.Default {
				groups = append(groups, g.Name)
			}
		}
	}
	if known != len(chosen) {
		fail("editor.nogroup", "")
		return
	}
	// The leaver's accounts there removed with it, when chosen: first, so a name of theirs is free for the join
	var drafts []statements.NewDraft
	if from := r.PostFormValue("from"); from != "" && r.PostFormValue("remove") == "on" {
		removes, key, why, err := s.leaverRemoves(r, ses, c, from, computer, r.PostFormValue("nocopy") == "on", now)
		if s.refusal(w, r, err) {
			return
		}
		if err != nil {
			s.internal(w, r, err)
			return
		}
		if key != "" {
			fail(key, why)
			return
		}
		drafts = removes
	}
	hash, err := statements.PutFile(r.Context(), s.Store, ses.AccountID, c.ID, it.Text)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	body, err := itemJob(hash, it, life, computer, values)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	drafts = append(drafts, statements.NewDraft{Type: verify.TypeJob, Body: body, Once: joinKey(values["employee"], computer)})
	ids, err := statements.SaveDraftsWith(r.Context(), s.Store, ses.AccountID, c.ID, drafts,
		func(ctx context.Context, tx pgx.Tx) ([]statements.NewDraft, error) {
			// The next state first, as a state's keeping locks the company before the audit log's head and a record
			d, err := statements.NextDraft(ctx, tx, ses.AccountID, c.ID, s.draftDefaults(), func(d *verify.StateDraft) error {
				i := slices.IndexFunc(d.Computers, func(x verify.Computer) bool { return x.ID == pc.ID })
				if i < 0 {
					return statements.ErrNotEnrolled // gone from the next state
				}
				own := slices.DeleteFunc(slices.Clone(d.Computers[i].Groups), func(g string) bool { return isDefault(*d, g) })
				if sameGroups(own, groups) {
					return nil
				}
				// The default groups it names stay named (every computer has them anyway)
				kept := slices.DeleteFunc(slices.Clone(d.Computers[i].Groups), func(g string) bool { return !isDefault(*d, g) })
				return statements.SetComputer(d, pc.ID, d.Computers[i].Name, true, append(kept, groups...))
			})
			if err != nil {
				return nil, err
			}
			if err := records.Give(ctx, tx, ses.AccountID, c.ID, e.ID, computer, holder, now); err != nil {
				return nil, err
			}
			if d == nil {
				return nil, nil
			}
			return []statements.NewDraft{*d}, nil
		})
	var bad *records.BadError
	var se *verify.SettingsError
	switch {
	case errors.Is(err, statements.ErrDrafted) && len(drafts) > 1:
		fail("give.waitingremove", "")
	case errors.Is(err, statements.ErrDrafted):
		fail("give.waitingalready", "")
	case errors.Is(err, statements.ErrNextEdited):
		fail("give.nextedited", "")
	case errors.Is(err, statements.ErrNoGroup):
		fail("editor.nogroup", "")
	case errors.Is(err, statements.ErrNotEnrolled):
		fail("give.nextedited", "")
	case errors.Is(err, records.ErrComputerTaken):
		fail("records.computertaken", "")
	case errors.Is(err, statements.ErrNoRelease), errors.Is(err, statements.ErrNoState):
		fail("give.norelease", "")
	case errors.Is(err, statements.ErrTooMany):
		fail("jobs.toomany", "")
	case errors.As(err, &bad):
		fail("give.left", "")
	case errors.As(err, &se), errors.Is(err, verify.ErrStatement):
		fail("give.badstate", err.Error())
	case s.refusal(w, r, err):
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/employee/"+e.ID+"?give="+url.QueryEscape(computer)+"&given="+strconv.Itoa(len(ids))+"#give",
			http.StatusSeeOther)
	}
}

// adoptAccounts drafts employee-adopt for each account chosen, together: one the computers' inventories list as
// adoptable, with values the item takes, on agents that take values.
func (s *Server) adoptAccounts(w http.ResponseWriter, r *http.Request, ses auth.Session) {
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
	fail := func(key, why string) { s.employeeAgain(w, r, ses, "adopt", key, why) }
	if e.Left != nil {
		fail("give.left", "")
		return
	}
	chosen := r.PostForm["account"]
	if len(chosen) == 0 {
		fail("adopt.nochoice", "")
		return
	}
	_, adopt, err := s.joinOf(r, ses, c, e, nil)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	st, err := s.newestState(r, ses, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if st == nil {
		fail("give.norelease", "")
		return
	}
	it, life, err := itemRules(adoptItem)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	var rows []AdoptRow
	var computers []string
	for _, v := range chosen {
		i := slices.IndexFunc(adopt.Rows, func(a AdoptRow) bool { return a.Value == v })
		if i < 0 {
			fail("adopt.gone", v[strings.IndexByte(v, ':')+1:])
			return
		}
		rows = append(rows, adopt.Rows[i])
		computers = append(computers, adopt.Rows[i].ComputerID)
	}
	// A reset pending would remove the account marked; a computer reset comes back as a new one
	for _, pc := range slices.Compact(slices.Sorted(slices.Values(computers))) {
		if pending, reset, err := statements.Resetting(r.Context(), s.Store, ses.AccountID, c.ID, pc, s.Auth.Now()); err != nil {
			s.internal(w, r, err)
			return
		} else if pending || reset {
			fail("adopt.resetting", "")
			return
		}
	}
	if old, err := s.oldAgents(r, ses, c.ID, st, JobForm{Computers: computers}); err != nil {
		s.internal(w, r, err)
		return
	} else if old != "" {
		fail("jobs.oldagent", old)
		return
	}
	hash, err := statements.PutFile(r.Context(), s.Store, ses.AccountID, c.ID, it.Text)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	emp, now := strings.ReplaceAll(e.ID, "-", ""), s.Auth.Now()
	var drafts []statements.NewDraft
	for _, row := range rows {
		values := map[string]string{"employee": emp, "account": row.Name, "min_length": joinMinLength}
		if why := checkItemValues(it, life, values, now); why != "" {
			fail("jobs.badvalues", row.ComputerName+": "+why)
			return
		}
		body, err := itemJob(hash, it, life, row.ComputerID, values)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		drafts = append(drafts, statements.NewDraft{Type: verify.TypeJob, Body: body, Once: adoptKey(emp, row.ComputerID, row.Name)})
	}
	_, err = statements.SaveDraftsWith(r.Context(), s.Store, ses.AccountID, c.ID, drafts,
		func(ctx context.Context, tx pgx.Tx) ([]statements.NewDraft, error) {
			return nil, records.Give(ctx, tx, ses.AccountID, c.ID, e.ID, "", false, now) // not left, under its lock
		})
	var bad *records.BadError
	switch {
	case errors.Is(err, statements.ErrDrafted):
		fail("adopt.waitingalready", "")
	case errors.Is(err, statements.ErrTooMany):
		fail("jobs.toomany", "")
	case errors.As(err, &bad):
		fail("give.left", "")
	case s.refusal(w, r, err):
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"/employee/"+e.ID+"?adopted="+strconv.Itoa(len(drafts))+"#adopt", http.StatusSeeOther)
	}
}

// isDefault is a default group of the draft's (every computer has it), case aside.
func isDefault(d verify.StateDraft, g string) bool {
	return slices.ContainsFunc(d.Default, func(x string) bool { return strings.EqualFold(x, g) })
}

// sameGroups is two lists of a computer's groups the same, order and case aside.
func sameGroups(a, b []string) bool {
	has := func(l []string, g string) bool {
		return slices.ContainsFunc(l, func(x string) bool { return strings.EqualFold(x, g) })
	}
	return !slices.ContainsFunc(a, func(g string) bool { return !has(b, g) }) && !slices.ContainsFunc(b, func(g string) bool { return !has(a, g) })
}

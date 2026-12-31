package web

import (
	"errors"
	"net/http"
	"strconv"
	"strings"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/statements"
)

// The hardware records, the employees and the sites (v1.3, requirement 35; docs/v1.3.md): the company's
// administrators edit them; a person with the right "data" sees the records of their units' computers.

// RecordRow is a record as the lists show it: with its employee's and site's names, and whether the employee's
// Windows account isn't the inventory's last signed-in user.
type RecordRow struct {
	records.Record
	Employee, Site string
	Differs        bool
}

// RecordsPage is the company's records.
type RecordsPage struct {
	Company    accounts.Company
	IsAdmin    bool
	Records    []RecordRow
	Unrecorded []computers.Computer // enrolled computers without a record (an administrator's page)
	// Offers are the records the computers without one, or with an empty one (as its enrollment made it, v1.4), may
	// take, by computer (one enrolled again: its serial); shown with the computer's empty record or in Unrecorded
	Offers map[string]records.Record
	Saved  string // what was just done ("saved", "removed")
	Import *ImportResult
}

// RecordPage is a record's form (an administrator's) or view (a person's).
type RecordPage struct {
	Company   accounts.Company
	IsAdmin   bool
	Record    records.Record
	Employees []records.Employee // those who haven't left, and the one it is assigned to
	Sites     []records.Site
	Holders   []records.Holder
	Error     string
	Field     string
	Saved     bool
	// BIOSState is what the record holds of its BIOS password (v1.4, part 33c-3): one held by a record without a
	// computer, the only copy, its removal must name (part 33c-2)
	BIOSState records.BIOSPasswordState
}

// EmployeesPage is the company's employees, with the form for a new one.
type EmployeesPage struct {
	Company   accounts.Company
	Employees []records.Employee
	Sites     map[string]string
	Saved     string
	Import    *ImportResult
	// LeaversShare is the company's share for the leavers' profiles (v1.3, 31b), ShareError its form's error
	LeaversShare string
	ShareError   string
}

// EmployeePage is an employee's form, with the equipment they had.
type EmployeePage struct {
	Company  accounts.Company
	Employee records.Employee
	Sites    []records.Site
	Members  []accounts.Member
	Held     []records.Holding
	// Accounts are the employee's Windows accounts on the computers, by their inventories (v1.3, requirement 31)
	Accounts []records.Account
	// Leave is how their leave stands; Give and Adopt give them a computer and adopt an account of theirs (v1.3, 31b;
	// nil for one who left)
	Leave *LeaveInfo
	Give  *GiveInfo
	Adopt *AdoptInfo
	After *AfterInfo // a leaver's computers (v1.3, 31b-3)
	// Invite is how the employee's own statistics stand: bound, invited, an invitation just made (v1.5, part 44d)
	Invite *InviteInfo
	Error  string
	Field  string
	Saved  bool
}

// SitesPage is the company's sites.
type SitesPage struct {
	Company accounts.Company
	Sites   []records.Site
	Error   string
	Field   string
	Saved   bool
}

// lastUserDiffers says whether an inventory's last signed-in user ("COMPUTER\name", "AzureAD\name") isn't an
// employee's Windows account (both known).
func lastUserDiffers(lastUser, account string) bool {
	if lastUser == "" || account == "" {
		return false
	}
	if i := strings.LastIndexByte(lastUser, '\\'); i >= 0 {
		lastUser = lastUser[i+1:]
	}
	return !strings.EqualFold(lastUser, account)
}

// recordsMay is what a person may see the records of: the computers of their units with "data" (nil for an
// administrator, who sees all).
func (s *Server) recordsMay(r *http.Request, ses auth.Session, c accounts.Company) (func(string) bool, error) {
	if c.Role == "admin" {
		return nil, nil
	}
	sc, err := statements.ScopeOf(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		return nil, err
	}
	return func(pc string) bool { return sc.May(statements.RightData, pc) }, nil
}

// names are the company's employees' and sites' names by id, and the employees' Windows accounts: an
// administrator's all; a person gets those of what they may see (empty maps), as records.List gives them.
func (s *Server) recordNames(r *http.Request, ses auth.Session, c accounts.Company) (employees, accounts_, sites map[string]string, err error) {
	employees, accounts_, sites = map[string]string{}, map[string]string{}, map[string]string{}
	list, err := records.Sites(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, st := range list {
		sites[st.ID] = st.Name
	}
	if c.Role != "admin" {
		return employees, accounts_, sites, nil
	}
	es, err := records.Employees(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		return nil, nil, nil, err
	}
	for _, e := range es {
		employees[e.ID], accounts_[e.ID] = e.Name, e.Account
	}
	return employees, accounts_, sites, nil
}

func (s *Server) recordsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showRecords(w, r, ses, importedOf(r))
}

// showRecords shows the company's records, with an import's result when there is one.
func (s *Server) showRecords(w http.ResponseWriter, r *http.Request, ses auth.Session, res *ImportResult) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	may, err := s.recordsMay(r, ses, c)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	list, err := records.List(r.Context(), s.Store, ses.AccountID, c.ID, may)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	employees, windows, sites, err := s.recordNames(r, ses, c)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if c.Role != "admin" { // a person sees the names of the employees of the records they see
		if employees, err = records.HolderNames(r.Context(), s.Store, ses.AccountID, c.ID, list); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	p := RecordsPage{Company: c, IsAdmin: c.Role == "admin", Saved: r.URL.Query().Get("done"), Import: res}
	recorded := map[string]bool{}
	for _, rec := range list {
		recorded[rec.ComputerID] = true
		p.Records = append(p.Records, RecordRow{Record: rec, Employee: employees[rec.EmployeeID], Site: sites[rec.SiteID],
			Differs: lastUserDiffers(rec.LastUser, windows[rec.EmployeeID])})
	}
	if p.IsAdmin {
		pcs, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		for _, pc := range pcs {
			if !recorded[pc.ID] {
				p.Unrecorded = append(p.Unrecorded, pc)
			}
		}
		if p.Offers, err = records.Offers(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	status := http.StatusOK
	if res != nil && res.Error != "" {
		status = http.StatusBadRequest
	}
	s.render(w, r, status, "records", &ses, Page{Data: p})
}

func (s *Server) recordPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showRecord(w, r, ses, nil, nil)
}

// showRecord shows a record's form: typed (after an error, with its error) or the kept one; a new one for an
// enrolled computer (?computer=) or for equipment not enrolled (?new=1).
func (s *Server) showRecord(w http.ResponseWriter, r *http.Request, ses auth.Session, typed *records.Record, fault error) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	may, err := s.recordsMay(r, ses, c)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p := RecordPage{Company: c, IsAdmin: c.Role == "admin", Saved: r.URL.Query().Get("saved") == "1"}
	q := r.URL.Query()
	switch {
	case typed != nil:
		p.Record = *typed
	case q.Get("id") != "" || q.Get("computer") != "":
		rec, found, err := records.Of(r.Context(), s.Store, ses.AccountID, c.ID, q.Get("id"), q.Get("computer"), may)
		switch {
		case errors.Is(err, records.ErrNotFound):
			s.fail(w, r, http.StatusNotFound, "error.notfound")
			return
		case err != nil:
			s.internal(w, r, err)
			return
		case found:
			p.Record = rec
		case q.Get("computer") != "" && p.IsAdmin: // a new record of an enrolled computer
			pcs, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID)
			if err != nil {
				s.internal(w, r, err)
				return
			}
			for _, pc := range pcs {
				if pc.ID == q.Get("computer") {
					p.Record = records.Record{ComputerID: pc.ID, ComputerName: pc.Name}
				}
			}
			if p.Record.ComputerID == "" {
				s.fail(w, r, http.StatusNotFound, "error.notfound")
				return
			}
		default:
			s.fail(w, r, http.StatusNotFound, "error.notfound")
			return
		}
	case q.Get("new") == "1" && p.IsAdmin:
	default:
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if p.Sites, err = records.Sites(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	if p.IsAdmin {
		all, err := records.Employees(r.Context(), s.Store, ses.AccountID, c.ID)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		for _, e := range all {
			if e.Left == nil || e.ID == p.Record.EmployeeID {
				p.Employees = append(p.Employees, e)
			}
		}
		if p.Record.ID != "" {
			if p.Holders, err = records.HoldersOf(r.Context(), s.Store, ses.AccountID, c.ID, p.Record.ID); err != nil {
				s.internal(w, r, err)
				return
			}
		}
	} else if p.Record.EmployeeID != "" {
		names, err := records.HolderNames(r.Context(), s.Store, ses.AccountID, c.ID, []records.Record{p.Record})
		if err != nil {
			s.internal(w, r, err)
			return
		}
		p.Employees = []records.Employee{{ID: p.Record.EmployeeID, Name: names[p.Record.EmployeeID]}}
	}
	if p.Record.ID != "" {
		if p.BIOSState, err = records.BIOSPasswordOf(r.Context(), s.Store, ses.AccountID, c.ID, p.Record.ID, ""); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	status := http.StatusOK
	if fault != nil {
		status = http.StatusBadRequest
		p.Error, p.Field = recordError(fault)
	}
	s.render(w, r, status, "record", &ses, Page{Data: p})
}

// recordError is the message of a refused edit, and the field at fault.
func recordError(err error) (key, field string) {
	var be *records.BadError
	switch {
	case errors.As(err, &be):
		return "records.bad", be.Field
	case errors.Is(err, records.ErrAccountTaken):
		return "records.accounttaken", "account"
	case errors.Is(err, records.ErrAccountMade):
		return "records.accountmade", "account"
	case errors.Is(err, records.ErrNameTaken):
		return "records.nametaken", "name"
	case errors.Is(err, records.ErrComputerTaken):
		return "records.computertaken", ""
	case errors.Is(err, records.ErrInUse):
		return "records.inuse", ""
	case errors.Is(err, records.ErrLeaveDated):
		return "leave.datefixed", "left"
	}
	return "error.badinput", ""
}

// refusal answers an edit the records package refused for who or what it is (not the input).
func (s *Server) refusal(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case errors.Is(err, records.ErrNotAdmin), errors.Is(err, records.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, records.ErrNotFound):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case err != nil:
		var be *records.BadError
		if errors.As(err, &be) || errors.Is(err, records.ErrAccountTaken) || errors.Is(err, records.ErrAccountMade) ||
			errors.Is(err, records.ErrNameTaken) || errors.Is(err, records.ErrComputerTaken) || errors.Is(err, records.ErrInUse) ||
			errors.Is(err, records.ErrLeaveDated) {
			return false
		}
		s.internal(w, r, err)
	default:
		return false
	}
	return true
}

func (s *Server) saveRecord(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	f := r.PostForm.Get
	rec := records.Record{ID: f("id"), ComputerID: f("computer"), ComputerName: f("computer_name"), Serial: f("serial"),
		Model: f("model"), EmployeeID: f("employee"), SiteID: f("site"), AssetTag: f("asset_tag"), Supplier: f("supplier"),
		Invoice: f("invoice"), Notes: f("notes")}
	var err error
	if rec.Purchased, err = records.Date(f("purchased")); err != nil {
		s.showRecord(w, r, ses, &rec, &records.BadError{Field: "purchased"})
		return
	}
	if rec.WarrantyUntil, err = records.Date(f("warranty")); err != nil {
		s.showRecord(w, r, ses, &rec, &records.BadError{Field: "warranty"})
		return
	}
	id, err := records.Save(r.Context(), s.Store, ses.AccountID, c.ID, rec, s.Auth.Now())
	if s.refusal(w, r, err) {
		return
	}
	if err != nil {
		s.showRecord(w, r, ses, &rec, err)
		return
	}
	http.Redirect(w, r, "/c/"+c.ID+"/record?id="+id+"&saved=1", http.StatusSeeOther)
}

func (s *Server) removeRecord(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	err := records.Remove(r.Context(), s.Store, ses.AccountID, c.ID, r.PostForm.Get("id"), r.PostForm.Get("bios_password") == "remove")
	if errors.Is(err, records.ErrBIOSPasswordHeld) { // one sent since the page was shown
		s.fail(w, r, http.StatusConflict, "records.biospasswordheld")
		return
	}
	if s.refusal(w, r, err) {
		return
	}
	http.Redirect(w, r, "/c/"+c.ID+"/records?done=removed", http.StatusSeeOther)
}

func (s *Server) employeesPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showEmployees(w, r, ses, importedOf(r))
}

// showEmployees shows the company's employees, with an import's result when there is one.
func (s *Server) showEmployees(w http.ResponseWriter, r *http.Request, ses auth.Session, res *ImportResult) {
	s.showEmployeesWith(w, r, ses, res, "")
}

// showEmployeesWith shows the employees, with the leavers' share form's error (a key of the panel's texts, or "").
func (s *Server) showEmployeesWith(w http.ResponseWriter, r *http.Request, ses auth.Session, res *ImportResult, shareError string) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	share, err := records.LeaversShare(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	list, err := records.Employees(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	_, _, sites, err := s.recordNames(r, ses, c)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	status := http.StatusOK
	if (res != nil && res.Error != "") || shareError != "" {
		status = http.StatusBadRequest
	}
	if shareError != "" {
		share = r.PostFormValue("share")
	}
	s.render(w, r, status, "employees", &ses, Page{Data: EmployeesPage{Company: c, Employees: list, Sites: sites,
		Saved: r.URL.Query().Get("done"), Import: res, LeaversShare: share, ShareError: shareError}})
}

func (s *Server) employeePage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showEmployee(w, r, ses, nil, nil)
}

// showEmployee shows an employee's form: typed (after an error) or the kept one ({id} "new" for a new one).
func (s *Server) showEmployee(w http.ResponseWriter, r *http.Request, ses auth.Session, typed *records.Employee, fault error) {
	s.showEmployeeWith(w, r, ses, typed, fault, nil, nil, nil, nil, nil)
}

// showEmployeeWith shows an employee's form, with the error of their leave, of a computer given or an account
// adopted, or of a leaver's computer, or an invitation just made or refused (each nil for none).
func (s *Server) showEmployeeWith(w http.ResponseWriter, r *http.Request, ses auth.Session, typed *records.Employee, fault error,
	leaveFault *LeaveInfo, giveFault *GiveInfo, adoptFault *AdoptInfo, afterFault *AfterInfo, invited *InviteInfo) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	p := EmployeePage{Company: c, Saved: r.URL.Query().Get("saved") == "1"}
	var err error
	switch id := r.PathValue("employee"); {
	case typed != nil:
		p.Employee = *typed
		if typed.ID != "" {
			_, p.Held, err = records.EmployeeOf(r.Context(), s.Store, ses.AccountID, c.ID, typed.ID)
		}
	case id != "new":
		p.Employee, p.Held, err = records.EmployeeOf(r.Context(), s.Store, ses.AccountID, c.ID, id)
	}
	if err == nil && p.Employee.ID != "" {
		p.Accounts, err = records.AccountsOf(r.Context(), s.Store, ses.AccountID, c.ID, p.Employee.ID)
	}
	if s.refusal(w, r, err) {
		return
	}
	if err == nil && p.Employee.ID != "" {
		if p.Leave, _, err = s.leaveOf(r, ses, c, p.Employee, p.Accounts); err != nil {
			s.internal(w, r, err)
			return
		}
		if n, err := strconv.Atoi(r.URL.Query().Get("leave")); err == nil && n >= 0 {
			p.Leave.Drafted = n
		}
		if leaveFault != nil {
			p.Leave.Error, p.Leave.Why = leaveFault.Error, leaveFault.Why
		}
		if p.Give, p.Adopt, err = s.joinOf(r, ses, c, p.Employee, p.Accounts); err != nil {
			s.internal(w, r, err)
			return
		}
		if p.After, err = s.afterOf(r, ses, c, p.Employee, p.Leave); err != nil {
			s.internal(w, r, err)
			return
		}
		if p.Invite, err = s.inviteOf(r, ses, c, p.Employee); err != nil {
			s.internal(w, r, err)
			return
		}
		if invited != nil {
			p.Invite.Link, p.Invite.Mailed, p.Invite.MailError, p.Invite.Error = invited.Link, invited.Mailed, invited.MailError, invited.Error
		}
		switch { // one who left has neither part, one who hasn't no computers of a leaver's: the page's own error
		case afterFault != nil && p.After != nil:
			p.After.Error, p.After.Why = afterFault.Error, afterFault.Why
		case afterFault != nil:
			p.Error = afterFault.Error
		case giveFault != nil && p.Give != nil:
			p.Give.Error, p.Give.Why = giveFault.Error, giveFault.Why
		case adoptFault != nil && p.Adopt != nil:
			p.Adopt.Error, p.Adopt.Why = adoptFault.Error, adoptFault.Why
		case giveFault != nil:
			p.Error = giveFault.Error
		case adoptFault != nil:
			p.Error = adoptFault.Error
		}
	}
	if p.Sites, err = records.Sites(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	if p.Members, err = accounts.Members(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	status := http.StatusOK
	if fault != nil || leaveFault != nil || giveFault != nil || adoptFault != nil || afterFault != nil || invited != nil && invited.Error != "" {
		status = http.StatusBadRequest
	}
	if fault != nil {
		p.Error, p.Field = recordError(fault)
	}
	s.render(w, r, status, "employee", &ses, Page{Data: p})
}

// adminAccountsOf are the company's newest signed state's admin_account and its next state's ("" for none), which
// no employee's Windows account may be: provisioning would take it over.
func (s *Server) adminAccountsOf(r *http.Request, ses auth.Session, company string) ([]string, error) {
	var out []string
	st, err := s.newestState(r, ses, company)
	if err != nil {
		return nil, err
	}
	if st != nil {
		out = append(out, st.Settings.AdminAccount)
	}
	next, err := statements.NextState(r.Context(), s.Store, ses.AccountID, company, s.draftDefaults())
	if err != nil {
		return nil, err
	}
	return append(out, next.Draft.Settings.AdminAccount), nil
}

func (s *Server) saveEmployee(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	f := r.PostForm.Get
	e := records.Employee{Name: f("name"), Email: f("email"), Account: f("account"), SiteID: f("site"),
		PanelAccount: f("panel_account"), Notes: f("notes")}
	if id := r.PathValue("employee"); id != "new" {
		e.ID = id
	}
	var err error
	if e.Joined, err = records.Date(f("joined")); err != nil {
		s.showEmployee(w, r, ses, &e, &records.BadError{Field: "joined"})
		return
	}
	if e.Left, err = records.Date(f("left")); err != nil {
		s.showEmployee(w, r, ses, &e, &records.BadError{Field: "left"})
		return
	}
	admins, err := s.adminAccountsOf(r, ses, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	id, err := records.SaveEmployee(r.Context(), s.Store, ses.AccountID, c.ID, e, admins, s.Auth.Now())
	if s.refusal(w, r, err) {
		return
	}
	if errors.Is(err, records.ErrLeaveDated) { // the leave's date shown as it stays
		if old, _, lerr := records.EmployeeOf(r.Context(), s.Store, ses.AccountID, c.ID, e.ID); lerr == nil {
			e.Left = old.Left
		}
	}
	if err != nil {
		s.showEmployee(w, r, ses, &e, err)
		return
	}
	http.Redirect(w, r, "/c/"+c.ID+"/employee/"+id+"?saved=1", http.StatusSeeOther)
}

func (s *Server) removeEmployee(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	err := records.RemoveEmployee(r.Context(), s.Store, ses.AccountID, c.ID, r.PathValue("employee"))
	if s.refusal(w, r, err) {
		return
	}
	if err != nil { // a Windows account wmanager made: the entry stays
		e, _, lerr := records.EmployeeOf(r.Context(), s.Store, ses.AccountID, c.ID, r.PathValue("employee"))
		if s.refusal(w, r, lerr) {
			return
		}
		s.showEmployee(w, r, ses, &e, err)
		return
	}
	http.Redirect(w, r, "/c/"+c.ID+"/employees?done=removed", http.StatusSeeOther)
}

func (s *Server) sitesPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showSites(w, r, ses, nil)
}

func (s *Server) showSites(w http.ResponseWriter, r *http.Request, ses auth.Session, fault error) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	list, err := records.Sites(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p := SitesPage{Company: c, Sites: list, Saved: r.URL.Query().Get("saved") == "1" && fault == nil}
	status := http.StatusOK
	if fault != nil {
		status = http.StatusBadRequest
		p.Error, p.Field = recordError(fault)
	}
	s.render(w, r, status, "sites", &ses, Page{Data: p})
}

func (s *Server) saveSite(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	var err error
	if r.PostForm.Get("remove") != "" {
		err = records.RemoveSite(r.Context(), s.Store, ses.AccountID, c.ID, r.PostForm.Get("id"))
	} else {
		_, err = records.SaveSite(r.Context(), s.Store, ses.AccountID, c.ID,
			records.Site{ID: r.PostForm.Get("id"), Name: r.PostForm.Get("name"), Notes: r.PostForm.Get("notes")})
	}
	if s.refusal(w, r, err) {
		return
	}
	if err != nil {
		s.showSites(w, r, ses, err)
		return
	}
	http.Redirect(w, r, "/c/"+c.ID+"/sites?saved=1", http.StatusSeeOther)
}

// computerRecord fills the computer's page with its record (v1.3, requirement 35), for whoever sees the page.
func (s *Server) computerRecord(r *http.Request, ses auth.Session, c accounts.Company, p *ComputerPage) error {
	may, err := s.recordsMay(r, ses, c)
	if err != nil {
		return err
	}
	rec, found, err := records.Of(r.Context(), s.Store, ses.AccountID, c.ID, "", p.Computer.ID, may)
	if err != nil || !found {
		return err
	}
	p.Record = &rec
	if rec.EmployeeID != "" {
		names, err := records.HolderNames(r.Context(), s.Store, ses.AccountID, c.ID, []records.Record{rec})
		if err != nil {
			return err
		}
		p.RecordEmployee = names[rec.EmployeeID]
		if c.Role == "admin" {
			e, _, err := records.EmployeeOf(r.Context(), s.Store, ses.AccountID, c.ID, rec.EmployeeID)
			if err != nil {
				return err
			}
			p.RecordDiffers = lastUserDiffers(rec.LastUser, e.Account)
		}
	}
	if rec.SiteID != "" {
		sites, err := records.Sites(r.Context(), s.Store, ses.AccountID, c.ID)
		if err != nil {
			return err
		}
		for _, st := range sites {
			if st.ID == rec.SiteID {
				p.RecordSite = st.Name
			}
		}
	}
	return nil
}

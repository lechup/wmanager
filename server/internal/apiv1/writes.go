package apiv1

import (
	"encoding/json/v2"
	"errors"
	"net/http"

	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/statements"
)

// The API's writes (v1.3, requirement 22b): starting the actions approved in advance a token names, on the computers
// of its units, and changing the records of its units' computers (with all units: any record, the employees and the
// sites). Each in the company's audit log as the token's (token:<id>, with its name and who made it), as the panel's
// changes are.

var errBody = errors.New("not the JSON this call takes")

// decode reads the request's body strictly.
func decode(r *http.Request, v any) error {
	if err := json.UnmarshalRead(r.Body, v, json.RejectUnknownMembers(true)); err != nil {
		return errBody
	}
	return nil
}

// --- starting an action

type startIn struct {
	Computers []string          `json:"computers"`
	Params    map[string]string `json:"params"`
}

type startOut struct {
	ID string `json:"id"` // the runs' id, as /action-runs lists them
}

func (a *API) startAction(w http.ResponseWriter, r *http.Request, q request) {
	var in startIn
	if err := decode(r, &in); err != nil {
		fail(w, http.StatusBadRequest, err.Error())
		return
	}
	if in.Params == nil {
		in.Params = map[string]string{}
	}
	if len(in.Computers) == 0 {
		fail(w, http.StatusBadRequest, "no computers")
		return
	}
	by := statements.Starter{Token: &statements.TokenStarter{ID: q.tok.ID, Name: q.tok.Name, MadeBy: q.tok.CreatedBy,
		Actions: q.tok.Actions, May: q.scope.May}}
	id, err := statements.StartActionBy(r.Context(), a.Store, by, q.tok.CompanyID, r.PathValue("action"), in.Computers, in.Params, a.now())
	switch {
	case errors.Is(err, statements.ErrNotTokens):
		fail(w, http.StatusForbidden, "the token may not start this action")
	case errors.Is(err, statements.ErrNoStateAction):
		fail(w, http.StatusNotFound, "the newest state has no such action")
	case errors.Is(err, statements.ErrLostComputer):
		fail(w, http.StatusConflict, "a computer marked lost runs isolation only")
	case errors.Is(err, statements.ErrNotWakeTarget):
		fail(w, http.StatusForbidden, "the computer to wake isn't one the wake action may wake, or is outside the token's units")
	case errors.Is(err, statements.ErrRemovedComputer):
		fail(w, http.StatusForbidden, "a computer removed from the server since the newest state was signed")
	case errors.Is(err, statements.ErrNotForThem):
		fail(w, http.StatusForbidden, "no computers, or one outside the token's units or the action's groups")
	case errors.Is(err, statements.ErrActionParam):
		fail(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, statements.ErrTooOften):
		fail(w, http.StatusTooManyRequests, "the action ran as often as it may this hour on a computer")
	case err != nil:
		a.internal(w, r, err)
	default:
		out(w, http.StatusCreated, startOut{id})
	}
}

// --- the records, employees and sites

type recordIn struct {
	Computer      string `json:"computer"`
	Serial        string `json:"serial"`
	Model         string `json:"model"`
	Employee      string `json:"employee"`
	Site          string `json:"site"`
	AssetTag      string `json:"asset_tag"`
	PurchasedOn   string `json:"purchased_on"` // YYYY-MM-DD, or ""
	Supplier      string `json:"supplier"`
	Invoice       string `json:"invoice"`
	WarrantyUntil string `json:"warranty_until"` // YYYY-MM-DD, or ""
	Notes         string `json:"notes"`
}

type employeeIn struct {
	Name     string `json:"name"`
	Email    string `json:"email"`
	Account  string `json:"account"`
	Site     string `json:"site"`
	JoinedOn string `json:"joined_on"` // YYYY-MM-DD, or ""
	LeftOn   string `json:"left_on"`   // YYYY-MM-DD, or ""
	Notes    string `json:"notes"`
}

type siteIn struct {
	Name  string `json:"name"`
	Notes string `json:"notes"`
}

type savedOut struct {
	ID string `json:"id"`
}

func (q request) recordsActor() records.Actor {
	return records.Actor{Token: &records.TokenActor{ID: q.tok.ID, Name: q.tok.Name, MadeBy: q.tok.CreatedBy, All: q.tok.AllUnits,
		May: q.scope.May}}
}

// recordsErr answers a refusal of the records; true when it was one.
func (a *API) recordsErr(w http.ResponseWriter, r *http.Request, err error) bool {
	var bad *records.BadError
	switch {
	case err == nil:
		return false
	case errors.Is(err, errBody):
		fail(w, http.StatusBadRequest, err.Error())
	case errors.As(err, &bad):
		fail(w, http.StatusBadRequest, "a bad "+bad.Field)
	case errors.Is(err, records.ErrNotFound):
		fail(w, http.StatusNotFound, "no such item in the token's units")
	case errors.Is(err, records.ErrNotYours):
		fail(w, http.StatusForbidden, "a computer outside the token's units, or equipment not enrolled without all units")
	case errors.Is(err, records.ErrNameTaken), errors.Is(err, records.ErrInUse), errors.Is(err, records.ErrAccountMade),
		errors.Is(err, records.ErrAccountTaken), errors.Is(err, records.ErrComputerTaken), errors.Is(err, records.ErrLeaveDated),
		errors.Is(err, records.ErrBIOSPasswordHeld):
		fail(w, http.StatusConflict, err.Error())
	default:
		a.internal(w, r, err)
	}
	return true
}

func (a *API) saveRecord(w http.ResponseWriter, r *http.Request, q request) {
	var in recordIn
	if a.recordsErr(w, r, decode(r, &in)) {
		return
	}
	rec := records.Record{ID: r.PathValue("id"), ComputerID: in.Computer, Serial: in.Serial, Model: in.Model, EmployeeID: in.Employee,
		SiteID: in.Site, AssetTag: in.AssetTag, Supplier: in.Supplier, Invoice: in.Invoice, Notes: in.Notes}
	var err error
	if rec.Purchased, err = records.Date(in.PurchasedOn); err != nil {
		fail(w, http.StatusBadRequest, "a bad purchased_on: YYYY-MM-DD")
		return
	}
	if rec.WarrantyUntil, err = records.Date(in.WarrantyUntil); err != nil {
		fail(w, http.StatusBadRequest, "a bad warranty_until: YYYY-MM-DD")
		return
	}
	id, err := records.SaveBy(r.Context(), a.Store, q.recordsActor(), q.tok.CompanyID, rec, a.now())
	if a.recordsErr(w, r, err) {
		return
	}
	saved(w, r, id)
}

func (a *API) removeRecord(w http.ResponseWriter, r *http.Request, q request) {
	if !a.recordsErr(w, r, records.RemoveBy(r.Context(), a.Store, q.recordsActor(), q.tok.CompanyID, r.PathValue("id"))) {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (a *API) saveEmployee(w http.ResponseWriter, r *http.Request, q request) {
	var in employeeIn
	if a.recordsErr(w, r, decode(r, &in)) {
		return
	}
	e := records.Employee{ID: r.PathValue("id"), Name: in.Name, Email: in.Email, Account: in.Account, SiteID: in.Site, Notes: in.Notes}
	var err error
	if e.Joined, err = records.Date(in.JoinedOn); err != nil {
		fail(w, http.StatusBadRequest, "a bad joined_on: YYYY-MM-DD")
		return
	}
	if e.Left, err = records.Date(in.LeftOn); err != nil {
		fail(w, http.StatusBadRequest, "a bad left_on: YYYY-MM-DD")
		return
	}
	admins, err := statements.AdminAccounts(r.Context(), a.Store, q.tok.CompanyID)
	if err != nil {
		a.internal(w, r, err)
		return
	}
	id, err := records.SaveEmployeeBy(r.Context(), a.Store, q.recordsActor(), q.tok.CompanyID, e, admins, a.now())
	if a.recordsErr(w, r, err) {
		return
	}
	saved(w, r, id)
}

func (a *API) removeEmployee(w http.ResponseWriter, r *http.Request, q request) {
	if !a.recordsErr(w, r, records.RemoveEmployeeBy(r.Context(), a.Store, q.recordsActor(), q.tok.CompanyID, r.PathValue("id"))) {
		w.WriteHeader(http.StatusNoContent)
	}
}

func (a *API) saveSite(w http.ResponseWriter, r *http.Request, q request) {
	var in siteIn
	if a.recordsErr(w, r, decode(r, &in)) {
		return
	}
	id, err := records.SaveSiteBy(r.Context(), a.Store, q.recordsActor(), q.tok.CompanyID,
		records.Site{ID: r.PathValue("id"), Name: in.Name, Notes: in.Notes})
	if a.recordsErr(w, r, err) {
		return
	}
	saved(w, r, id)
}

func (a *API) removeSite(w http.ResponseWriter, r *http.Request, q request) {
	if !a.recordsErr(w, r, records.RemoveSiteBy(r.Context(), a.Store, q.recordsActor(), q.tok.CompanyID, r.PathValue("id"))) {
		w.WriteHeader(http.StatusNoContent)
	}
}

// saved answers a save: 201 for a new item (POST), 200 for one changed (PUT).
func saved(w http.ResponseWriter, r *http.Request, id string) {
	status := http.StatusOK
	if r.Method == http.MethodPost {
		status = http.StatusCreated
	}
	out(w, status, savedOut{id})
}

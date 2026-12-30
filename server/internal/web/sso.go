package web

import (
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/sso"
	"github.com/lechup/wmanager/server/internal/statements"
)

// SSO for the panel (v1.3, requirement 20; docs/v1.3.md "20 SSO for the panel"), its connections: a company's, set by
// its administrators on the company's page "SSO"; the owner's, for their own team, on the owner's; the e-mail domains
// each signs in, asked for there and approved by the owner.

// SSOCallbackPath is the address a provider sends its sign-ins back to (the redirect URI its client names).
const SSOCallbackPath = sso.CallbackPath

// SSOPage is a connection's page: a company's (Owner false) or the owner's.
type SSOPage struct {
	Owner      bool
	Base       string // the page's address
	Company    accounts.Company
	Connection *sso.Connection
	Domains    []sso.Domain // the connection's
	All        []sso.Domain // all the connections', for the owner to approve
	Companies  []accounts.Company
	Rights     []string
	Form       SSOForm
	Rows       []SSORow
	Callback   string // the redirect URI to give the provider ("" without the server's public address)
	// SAMLMetadata and SAMLACS are a SAML connection's metadata of the panel (also its entity id) and its assertion
	// consumer service, to give the identity provider ("" without the server's public address)
	SAMLMetadata, SAMLACS string
	Bad                   string // the field refused
	Why                   string // why the issuer's discovery, or the SAML metadata, couldn't be read
	Done                  string // what was just done: one of ssoDone
	Counted               bool   // Done says how many (DoneN): a consent at once given or withdrawn
	DoneN                 int
	// AtOnce is the owner's consents at once (20c): each approved domain's, then each company's, with accounts to link
	// or consents
	AtOnce []SSOAtOnce
	// OwnerName and OwnerRules are the owner's connection's rules for this company (a company's page)
	OwnerName  string
	OwnerRules []sso.Rule
	// InState are the groups of the company's newest state (a company's page): a rule's units it doesn't have are
	// shown as given ahead
	InState []string
	// Required is the company's SSO required (a company's page)
	Required *sso.Required
}

// ssoDone are what a page's ?done= may say (anything else says nothing).
var ssoDone = []string{"saved", "removed", "asked", "domainremoved", "approved", "refused", "required", "reread", "allowall", "withdrawall"}

// ssoCounted are the ssoDone that say how many (?n=).
var ssoCounted = []string{"allowall", "withdrawall"}

// SSOAtOnce is a row of the owner's consents at once: a domain's, or a company's (its id and name).
type SSOAtOnce struct {
	Domain, Company, Name string
	sso.AtOnce
}

// SSOForm is the connection's form, as set or as sent: OIDC's fields, and SAML's (the metadata pasted as sent, its
// address, the attribute of the e-mail; the metadata kept's time and SHA-256).
type SSOForm struct {
	Kind                                                string
	Name, Issuer, ClientID, GroupsClaim, MFAAmr, MFAAcr string
	HasSecret                                           bool
	MetadataXML, MetadataURL, EmailAttribute            string
	MetadataReadAt                                      *time.Time
	MetadataSHA256                                      string
}

// SSORow is a rule of the mapping in the form, I its number.
type SSORow struct {
	I                    int
	Group, Company, Role string
	Units                string
	Rights               []string
	NotInState           string // its units the company's newest state doesn't have (a company's page)
}

// ssoRows are the rules as rows, and a few empty ones to add rules.
func ssoRows(rules []sso.Rule) []SSORow {
	var rows []SSORow
	for i, r := range rules {
		rows = append(rows, SSORow{I: i, Group: r.Group, Company: r.Company, Role: r.Role, Units: strings.Join(r.Units, ", "), Rights: r.Rights})
	}
	for range 3 {
		rows = append(rows, SSORow{I: len(rows)})
	}
	return rows
}

// ssoTarget is the company a request's connection is (its administrators'), or "" for the owner's: false when the
// answer was given.
func (s *Server) ssoTarget(w http.ResponseWriter, r *http.Request, ses auth.Session) (SSOPage, bool) {
	if r.PathValue("company") == "" {
		if !ses.IsOwner {
			s.fail(w, r, http.StatusNotFound, "error.notfound")
			return SSOPage{}, false
		}
		return SSOPage{Owner: true, Base: "/admin/sso"}, true
	}
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return SSOPage{}, false
	}
	return SSOPage{Company: c, Base: "/c/" + c.ID + "/sso"}, true
}

func (s *Server) ssoPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	p, ok := s.ssoTarget(w, r, ses)
	if !ok {
		return
	}
	if d := r.URL.Query().Get("done"); slices.Contains(ssoDone, d) {
		p.Done = d
		if slices.Contains(ssoCounted, d) { // how many, or nothing said
			if n, err := strconv.Atoi(r.URL.Query().Get("n")); err != nil || n < 0 {
				p.Done = ""
			} else {
				p.Counted, p.DoneN = true, n
			}
		}
	}
	s.showSSO(w, r, ses, p, nil)
}

// showSSO shows the page, its form the connection's (or the one sent, when f isn't nil).
func (s *Server) showSSO(w http.ResponseWriter, r *http.Request, ses auth.Session, p SSOPage, f *sso.Form) {
	c, ds, err := sso.Get(r.Context(), s.Store, ses.AccountID, p.Company.ID)
	if err != nil {
		s.ssoError(w, r, err)
		return
	}
	p.Connection, p.Domains, p.Rights = c, ds, statements.ServerRights
	if !p.Owner {
		if p.OwnerName, p.OwnerRules, err = sso.OwnerRules(r.Context(), s.Store, ses.AccountID, p.Company.ID); err != nil {
			s.internal(w, r, err)
			return
		}
		req, err := sso.GetRequired(r.Context(), s.Store, ses.AccountID, p.Company.ID)
		if err != nil {
			s.ssoError(w, r, err)
			return
		}
		p.Required = &req
		st, err := s.newestState(r, ses, p.Company.ID)
		if err != nil {
			s.internal(w, r, err)
			return
		}
		p.InState = append([]string{}, statements.GroupNames(st)...)
	}
	if p.Owner {
		if p.All, err = sso.AllDomains(r.Context(), s.Store, ses.AccountID); err != nil {
			s.internal(w, r, err)
			return
		}
		if p.Companies, err = accounts.AllCompanies(r.Context(), s.Store, accounts.Actor{AccountID: ses.AccountID}); err != nil {
			s.internal(w, r, err)
			return
		}
		domains, companies, err := sso.AtOnceCounts(r.Context(), s.Store, ses.AccountID, s.Auth.Now())
		if err != nil {
			s.internal(w, r, err)
			return
		}
		for _, d := range p.All {
			if n, ok := domains[d.Domain]; ok && d.ApprovedAt != nil {
				p.AtOnce = append(p.AtOnce, SSOAtOnce{Domain: d.Domain, AtOnce: n})
			}
		}
		for _, c := range p.Companies {
			if n, ok := companies[c.ID]; ok {
				p.AtOnce = append(p.AtOnce, SSOAtOnce{Company: c.ID, Name: c.Name, AtOnce: n})
			}
		}
	}
	switch {
	case f != nil:
		p.Form = SSOForm{Kind: f.Kind, Name: f.Name, Issuer: f.Issuer, ClientID: f.ClientID, GroupsClaim: f.GroupsClaim,
			MFAAmr: strings.Join(f.MFAAmr, ", "), MFAAcr: strings.Join(f.MFAAcr, ", "), HasSecret: c != nil && c.Kind == sso.KindOIDC,
			MetadataXML: f.MetadataXML, MetadataURL: f.MetadataURL, EmailAttribute: f.EmailAttribute}
		p.Rows = ssoRows(f.Mapping)
	case c != nil:
		p.Form = SSOForm{Kind: c.Kind, Name: c.Name, Issuer: c.Issuer, ClientID: c.ClientID, GroupsClaim: c.GroupsClaim,
			MFAAmr: strings.Join(c.MFAAmr, ", "), MFAAcr: strings.Join(c.MFAAcr, ", "), HasSecret: c.Kind == sso.KindOIDC,
			MetadataURL: c.MetadataURL, EmailAttribute: c.EmailAttribute}
		p.Rows = ssoRows(c.Mapping)
	default:
		p.Form = SSOForm{Kind: sso.KindOIDC, GroupsClaim: "groups", MFAAmr: "mfa"}
		p.Rows = ssoRows(nil)
	}
	if p.Form.Kind == "" {
		p.Form.Kind = sso.KindOIDC
	}
	if !p.Owner { // (the owner sees no company's state)
		for i, row := range p.Rows {
			var out []string
			for u := range strings.SplitSeq(row.Units, ",") {
				if u = strings.TrimSpace(u); u != "" && !slices.ContainsFunc(p.InState, func(g string) bool { return strings.EqualFold(g, u) }) {
					out = append(out, u)
				}
			}
			p.Rows[i].NotInState = strings.Join(out, ", ")
		}
	}
	if c != nil && c.Kind == sso.KindSAML {
		p.Form.MetadataReadAt, p.Form.MetadataSHA256 = c.MetadataReadAt, c.MetadataSHA256
	}
	if base := strings.TrimSuffix(s.PublicURL, "/"); base != "" {
		p.Callback = base + SSOCallbackPath
		if c != nil && c.Kind == sso.KindSAML {
			p.SAMLMetadata, p.SAMLACS = base+sso.SAMLMetadataPath(c.ID), base+sso.SAMLACSPath
		}
	}
	status := http.StatusOK
	if p.Bad != "" {
		status = http.StatusBadRequest
	}
	s.render(w, r, status, "sso", &ses, Page{Data: p})
}

// ssoError answers an error of package sso.
func (s *Server) ssoError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, sso.ErrNotAdmin):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, sso.ErrNotOwner), errors.Is(err, sso.ErrNone):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	default:
		s.internal(w, r, err)
	}
}

// splitList is a list of values the form gives in one field, by commas or spaces.
func splitList(v string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r' })
}

func (s *Server) ssoSet(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	p, ok := s.ssoTarget(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	v := r.PostForm
	f := sso.Form{Kind: v.Get("kind"), Name: v.Get("name"), Issuer: v.Get("issuer"), ClientID: v.Get("client_id"), ClientSecret: v.Get("client_secret"),
		GroupsClaim: v.Get("groups_claim"), MFAAmr: splitList(v.Get("mfa_amr")), MFAAcr: splitList(v.Get("mfa_acr")),
		MetadataXML: v.Get("metadata_xml"), MetadataURL: v.Get("metadata_url"), EmailAttribute: v.Get("email_attribute")}
	if f.Kind == sso.KindSAML { // SAML's context values: URIs, one a line or by commas
		f.MFAAcr = splitList(v.Get("saml_context"))
		f.GroupsClaim = v.Get("groups_attribute")
	}
	for i := 0; i < sso.MaxRules+10; i++ {
		key := fmt.Sprintf("rule%d_", i)
		if _, ok := v[key+"group"]; !ok {
			break
		}
		f.Mapping = append(f.Mapping, sso.Rule{Group: v.Get(key + "group"), Company: v.Get(key + "company"), Role: v.Get(key + "role"),
			Units: strings.Split(v.Get(key+"units"), ","), Rights: v[key+"rights"]})
	}
	err := sso.Set(r.Context(), s.Store, s.targetClient(), ses.AccountID, p.Company.ID, f, s.Auth.Now())
	var bad *sso.BadError
	switch {
	case errors.Is(err, sso.ErrRequired): // another issuer would leave the company that requires SSO without it
		p.Bad = "required"
		s.showSSO(w, r, ses, p, &f)
		return
	case errors.As(err, &bad):
		p.Bad = bad.Field
		if (bad.Field == "discovery" || bad.Field == "metadata") && bad.Err != nil {
			p.Why = bad.Err.Error()
		}
		f.ClientSecret = ""
		s.showSSO(w, r, ses, p, &f)
	case err != nil:
		s.ssoError(w, r, err)
	default:
		http.Redirect(w, r, p.Base+"?done=saved", http.StatusSeeOther)
	}
}

// ssoReread reads a SAML connection's metadata again from its address (the provider changed its keys).
func (s *Server) ssoReread(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	p, ok := s.ssoTarget(w, r, ses)
	if !ok {
		return
	}
	err := sso.Reread(r.Context(), s.Store, s.targetClient(), ses.AccountID, p.Company.ID, s.Auth.Now())
	var bad *sso.BadError
	switch {
	case errors.Is(err, sso.ErrRequired):
		p.Bad = "required"
		s.showSSO(w, r, ses, p, nil)
	case errors.As(err, &bad):
		p.Bad = bad.Field
		if bad.Err != nil {
			p.Why = bad.Err.Error()
		}
		s.showSSO(w, r, ses, p, nil)
	case err != nil:
		s.ssoError(w, r, err)
	default:
		http.Redirect(w, r, p.Base+"?done=reread", http.StatusSeeOther)
	}
}

// samlMetadata is a SAML connection's metadata of the panel, for its identity provider: public, as its entity id is
// its address.
func (s *Server) samlMetadata(w http.ResponseWriter, r *http.Request) {
	base := strings.TrimSuffix(s.PublicURL, "/")
	if base == "" {
		s.fail(w, r, http.StatusServiceUnavailable, "sso.nopublicurl")
		return
	}
	md, err := sso.SAMLMetadata(r.Context(), s.Store, r.PathValue("connection"), base)
	if errors.Is(err, sso.ErrNone) {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	w.Header().Set("Content-Disposition", `inline; filename="wmanager-saml-metadata.xml"`)
	_, _ = w.Write(md)
}

func (s *Server) ssoRemove(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	p, ok := s.ssoTarget(w, r, ses)
	if !ok {
		return
	}
	if err := sso.Remove(r.Context(), s.Store, ses.AccountID, p.Company.ID, s.Auth.Now()); errors.Is(err, sso.ErrRequired) {
		p.Bad = "required"
		s.showSSO(w, r, ses, p, nil)
		return
	} else if err != nil {
		s.ssoError(w, r, err)
		return
	}
	http.Redirect(w, r, p.Base+"?done=removed", http.StatusSeeOther)
}

func (s *Server) ssoAskDomain(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	p, ok := s.ssoTarget(w, r, ses)
	if !ok {
		return
	}
	err := sso.AskDomain(r.Context(), s.Store, ses.AccountID, p.Company.ID, r.PostFormValue("domain"), s.Auth.Now())
	var bad *sso.BadError
	switch {
	case errors.As(err, &bad):
		p.Bad = bad.Field
	case errors.Is(err, sso.ErrTaken):
		p.Bad = "taken"
	case errors.Is(err, sso.ErrNoConnection):
		p.Bad = "noconnection"
	case err != nil:
		s.ssoError(w, r, err)
		return
	default:
		http.Redirect(w, r, p.Base+"?done=asked", http.StatusSeeOther)
		return
	}
	s.showSSO(w, r, ses, p, nil)
}

func (s *Server) ssoRemoveDomain(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	p, ok := s.ssoTarget(w, r, ses)
	if !ok {
		return
	}
	if err := sso.RemoveDomain(r.Context(), s.Store, ses.AccountID, p.Company.ID, r.PostFormValue("domain"), s.Auth.Now()); errors.Is(err, sso.ErrRequired) {
		p.Bad = "required"
		s.showSSO(w, r, ses, p, nil)
		return
	} else if err != nil {
		s.ssoError(w, r, err)
		return
	}
	http.Redirect(w, r, p.Base+"?done=domainremoved", http.StatusSeeOther)
}

// ssoApprove approves a company's domain, for the owner.
func (s *Server) ssoApprove(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	if err := sso.Approve(r.Context(), s.Store, ses.AccountID, r.PostFormValue("domain"), s.Auth.Now()); err != nil {
		s.ssoError(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/sso?done=approved", http.StatusSeeOther)
}

// ssoRefuse removes any connection's domain, for the owner.
func (s *Server) ssoRefuse(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	if err := sso.Refuse(r.Context(), s.Store, ses.AccountID, r.PostFormValue("domain"), s.Auth.Now()); err != nil {
		s.ssoError(w, r, err)
		return
	}
	http.Redirect(w, r, "/admin/sso?done=refused", http.StatusSeeOther)
}

// hasRight says whether a row of the mapping gives a right (the template's checkboxes).
func (r SSORow) HasRight(right string) bool { return slices.Contains(r.Rights, right) }

// ssoRequired sets whether the company requires SSO, and its accounts for a provider that is down.
func (s *Server) ssoRequired(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	p, ok := s.ssoTarget(w, r, ses)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	by := auth.Opener{AccountID: ses.AccountID, SSO: ses.SSO, SecondFactor: ses.SecondFactor}
	err := sso.SetRequired(r.Context(), s.Store, by, p.Company.ID, r.PostForm.Get("required") == "on", r.PostForm["breakglass"], s.Auth.Now())
	switch {
	case errors.Is(err, sso.ErrBreakglassMany):
		p.Bad = "breakglassmany"
	case errors.Is(err, sso.ErrBreakglassAccount):
		p.Bad = "breakglassaccount"
	case errors.Is(err, sso.ErrNotCovered):
		p.Bad = "notcovered"
	case errors.Is(err, sso.ErrLockout):
		p.Bad = "lockout"
	case err != nil:
		s.ssoError(w, r, err)
		return
	default:
		http.Redirect(w, r, p.Base+"?done=required", http.StatusSeeOther)
		return
	}
	s.showSSO(w, r, ses, p, nil)
}

// SSORequiredPage tells a member the company requires SSO: its connections' links, and whether the account is one of
// its two for a provider that is down (which sign in with a password and a passkey).
type SSORequiredPage struct {
	Links      []sso.Link
	Breakglass bool
}

// opens lets a session into a company that requires SSO only as auth.Opens says; else the page that tells how (false).
func (s *Server) opens(w http.ResponseWriter, r *http.Request, ses auth.Session, company string) bool {
	ok, err := s.Auth.Opens(r.Context(), token(r), ses, company)
	if errors.Is(err, auth.ErrClosed) { // (v1.3, requirement 26c)
		if isJSON(r) {
			jsonOut(w, http.StatusGone, []byte(`{"error":"closed"}`))
			return false
		}
		s.fail(w, r, http.StatusGone, "error.companyclosed")
		return false
	}
	if err != nil {
		s.internal(w, r, err)
		return false
	}
	if ok {
		return true
	}
	if isJSON(r) {
		jsonOut(w, http.StatusForbidden, []byte(`{"error":"ssorequired"}`))
		return false
	}
	var p SSORequiredPage
	if p.Links, err = sso.Covering(r.Context(), s.Store, company); err == nil {
		p.Breakglass, err = s.Auth.Breakglass(r.Context(), ses.AccountID, company)
	}
	if err != nil {
		s.internal(w, r, err)
		return false
	}
	s.render(w, r, http.StatusForbidden, "ssorequired", &ses, Page{Data: p})
	return false
}

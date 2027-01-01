// Package web is the panel (requirement 8): few screens of plain HTML from Go templates, no frontend framework and
// no build step. Its only JavaScript is two small static files, for passkeys (static/passkey.js) and for following
// SSO's link (static/go.js). It signs nothing: statements are signed in wmanager-sign.
//
// Every response carries a strict Content Security Policy. Forms that change something are refused when they
// come from another site (Sec-Fetch-Site or Origin) or, inside a session, without the session's CSRF token. The
// session cookie is __Host-, Secure, HttpOnly and SameSite=Strict.
package web

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/agentapi"
	"github.com/lechup/wmanager/server/internal/alerts"
	"github.com/lechup/wmanager/server/internal/apiv1"
	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/chains"
	"github.com/lechup/wmanager/server/internal/compliance"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/events"
	"github.com/lechup/wmanager/server/internal/loki"
	"github.com/lechup/wmanager/server/internal/notify"
	"github.com/lechup/wmanager/server/internal/reach"
	"github.com/lechup/wmanager/server/internal/receivers"
	"github.com/lechup/wmanager/server/internal/records"
	"github.com/lechup/wmanager/server/internal/releases"
	"github.com/lechup/wmanager/server/internal/safehttp"
	"github.com/lechup/wmanager/server/internal/signapi"
	"github.com/lechup/wmanager/server/internal/sso"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/server/internal/store"
)

//go:embed templates/*.html static/*
var files embed.FS

// CookieName is the session cookie. The __Host- prefix makes the browser keep it only from https, for this host
// and path /.
const CookieName = "__Host-wmanager"

// Server is the panel.
type Server struct {
	Store     *store.Store
	Auth      *auth.Service
	Log       *slog.Logger
	PublicURL string // e.g. https://wm.example.com; "" means the request's host
	// Mail is the server's e-mail, for the employees' invitations (v1.5, part 44d); nil: their links shown instead
	Mail     Mailer
	FilesDir string // where files added with wmanager-sign add-file are kept; "" refuses them
	AgentDir string // where the release's signed wmanager-agent.exe is, for installers; "" makes none
	LokiURL  string // where the computers' logs go, each company in its tenant (its id); "" passes none on
	LokiKeep int    // how long that Loki keeps them, in days (WMANAGER_LOKI_KEEP): a company's period of logs at most
	// LokiClient is the client the logs and a company's own Loki's test line go with (http.DefaultClient when nil)
	LokiClient *http.Client
	// InventoryEvery is how often at most a computer's inventory is taken (inventory.Every when 0; tests shorten it)
	InventoryEvery time.Duration
	Hub            notify.Hub    // wakes the agents' long polls when something new is kept
	PollFor        time.Duration // how long an agent's poll waits (agentapi.PollFor when 0; tests shorten it)

	// PrivateTargets lets the addresses a company's administrators give (its own Loki, its alerts' webhooks) be private
	// ones, on the server's network (WMANAGER_PRIVATE_TARGETS); else they are public ones only (safehttp)
	PrivateTargets bool
	// Alerts sends the alerts' e-mail and webhooks: here, the tests an administrator asks for (nil: none)
	Alerts *alerts.Sender
	// Receivers sends the companies' events (v1.3, 21b); nil: the panel's tests of a receiver are refused
	Receivers *receivers.Sender
	// Reach notes the networks the agents' polls come from (v1.4, part 38c-2b); nil: none noted
	Reach *reach.Recorder

	stop           chan struct{} // closed when the server shuts down: the agents' polls answer at once
	stopOnce       sync.Once
	targetMu       sync.Mutex
	target         *http.Client // targetClient's, made of targetOf
	targetOf       *http.Client
	targetPrivate  bool
	TrustedProxies []netip.Prefix // whose X-Forwarded-For is believed

	pages map[string]*template.Template
}

// New returns the panel.
func New(s *store.Store, a *auth.Service, log *slog.Logger) (*Server, error) {
	srv := &Server{Store: s, Auth: a, Log: log, pages: map[string]*template.Template{}, stop: make(chan struct{})}
	names, err := fs.Glob(files, "templates/*.html")
	if err != nil {
		return nil, err
	}
	for _, n := range names {
		page := strings.TrimSuffix(strings.TrimPrefix(n, "templates/"), ".html")
		if page == "layout" {
			continue
		}
		t, err := template.New("layout.html").Funcs(funcs).ParseFS(files, "templates/layout.html", n)
		if err != nil {
			return nil, fmt.Errorf("web: %s: %w", n, err)
		}
		srv.pages[page] = t
	}
	return srv, nil
}

var funcs = template.FuncMap{
	// t is replaced per request with the request's language.
	"t":  func(key string, args ...any) string { return key },
	"tm": func(kept string) string { return kept },
	// alerttext, eventtext and resulttext are replaced per request too (AlertText, EventText, ResultText)
	"alerttext":   func(a alerts.Alert) string { return a.Kind },
	"eventtext":   func(e events.Stored) string { return e.Kind },
	"eventfields": EventFieldsOf,
	"resulttext":  func(r compliance.Result) string { return r.Reason },
	"time":        func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 UTC") },
	"hm":          hoursMinutes,
	"mb":          megabytes,
	"timep": func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.UTC().Format("2006-01-02 15:04:05 UTC")
	},
	"month": func(t time.Time) string { return t.UTC().Format("2006-01") },
	"date": func(t *time.Time) string {
		if t == nil {
			return ""
		}
		return t.UTC().Format(time.DateOnly)
	},
	"b64":  func(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) },
	"join": func(xs []string) string { return strings.Join(xs, ", ") },
	"list": func(xs ...string) []string { return xs },
	"has":  func(xs []string, x string) bool { return slices.Contains(xs, x) },
	"deref": func(p *int64) int64 {
		if p == nil {
			return 0
		}
		return *p
	},
	"hasFold": func(xs []string, x string) bool {
		return slices.ContainsFunc(xs, func(y string) bool { return strings.EqualFold(y, x) })
	},
	"keyfp": func(id string) string {
		if len(id) < 32 {
			return id
		}
		var g []string
		for i := 0; i < 32; i += 4 {
			g = append(g, strings.ToUpper(id[i:i+4]))
		}
		return strings.Join(g, "-")
	},
}

// Handler is the panel's routes, with its protections around them.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// Every embedded script and style sheet, not a list kept by hand: a file left off it (go.js) answered 404. Nothing
	// else under static/ is served (a folder, an editor's backup).
	statics, err := fs.ReadDir(files, "static")
	if err != nil {
		panic(err) // embedded at build time
	}
	for _, e := range statics {
		f := e.Name()
		if e.IsDir() || !strings.HasSuffix(f, ".js") && !strings.HasSuffix(f, ".css") {
			continue
		}
		mux.HandleFunc("GET /static/"+f, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "public, max-age=3600")
			http.ServeFileFS(w, r, files, "static/"+f)
		})
	}
	mux.HandleFunc("GET /healthz", s.healthz)

	mux.HandleFunc("GET /signin", s.signinPage)
	mux.HandleFunc("POST /signin", s.signin)
	mux.HandleFunc("GET /signin/sso/callback", s.ssoCallback)
	mux.HandleFunc("GET /signin/sso/{connection}", s.ssoLink)
	mux.HandleFunc("GET /signin/saml/{connection}/metadata", s.samlMetadata)
	mux.HandleFunc("POST "+sso.SAMLACSPath, s.samlACS)
	mux.HandleFunc("GET /signin/code", s.passwordStep(s.codePage))
	mux.HandleFunc("POST /signin/code", s.passwordStep(s.code))
	mux.HandleFunc("GET /signin/totp", s.passwordStep(s.totpPage))
	mux.HandleFunc("POST /signin/totp", s.passwordStep(s.totp))
	mux.HandleFunc("POST /signin/passkey/begin", s.passwordStep(s.passkeySignInBegin))
	mux.HandleFunc("POST /signin/passkey/finish", s.passwordStep(s.passkeySignInFinish))
	mux.HandleFunc("POST "+passkeyAlonePath+"begin", s.passkeyAloneBegin)
	mux.HandleFunc("POST "+passkeyAlonePath+"finish", s.passkeyAloneFinish)
	mux.HandleFunc("GET /setup/{token}", s.setupPage)
	mux.HandleFunc("POST /setup/{token}", s.setup)
	mux.HandleFunc("POST /signout", s.full(s.signout))

	mux.HandleFunc("GET /{$}", s.full(s.home))
	mux.HandleFunc("GET /account", s.full(s.account))
	mux.HandleFunc("POST /account/passkey/begin", s.full(s.passkeyAddBegin))
	mux.HandleFunc("POST /account/passkey/finish", s.full(s.passkeyAddFinish))
	// A passkey checked in a session (v1.3, requirement 20a), and the vouching for one
	mux.HandleFunc("POST /account/passkey/check/begin", s.full(s.passkeyCheckBegin))
	mux.HandleFunc("POST /account/passkey/check/finish", s.full(s.passkeyCheckFinish))
	mux.HandleFunc("GET /c/{company}/passkeys", s.full(s.vouchPage))
	mux.HandleFunc("POST /c/{company}/passkeys", s.full(s.stepUp(s.vouch)))
	mux.HandleFunc("GET /admin/passkeys", s.owner(s.vouchPage))
	mux.HandleFunc("POST /admin/passkeys", s.owner(s.vouch))
	mux.HandleFunc("POST /c/{company}/passkeys/withdraw", s.full(s.stepUp(s.withdraw)))
	// End sessions (v1.3, requirement 20a)
	mux.HandleFunc("POST /account/sessions/end", s.full(s.endMySessions))
	mux.HandleFunc("POST /c/{company}/member/{account}/end-sessions", s.full(s.stepUp(s.endMemberSessions)))
	mux.HandleFunc("POST /admin/sessions/end", s.owner(s.endAccountSessions))
	mux.HandleFunc("POST /account/sso/link", s.full(s.ssoLinkAccount))
	mux.HandleFunc("POST /admin/sso/link-allow", s.owner(s.ssoLinkAllow))
	mux.HandleFunc("POST /admin/sso/link-withdraw", s.owner(s.ssoLinkWithdraw))
	mux.HandleFunc("POST /admin/sso/link-allow-all", s.owner(s.ssoAllowAll))
	mux.HandleFunc("POST /admin/sso/link-withdraw-all", s.owner(s.ssoWithdrawAll))
	mux.HandleFunc("POST /admin/passkeys/withdraw", s.owner(s.withdraw))
	mux.HandleFunc("POST /account/passkey/remove", s.full(s.passkeyRemove))
	mux.HandleFunc("POST /account/sign-code", s.full(s.signCode))
	mux.HandleFunc("POST /account/sign-revoke", s.full(s.signRevoke))
	mux.HandleFunc("GET /c/{company}", s.full(s.company))
	mux.HandleFunc("GET /c/{company}/computer/{computer}", s.full(s.computerPage))
	mux.HandleFunc("POST /c/{company}/computer/{computer}/bitlocker-key", s.full(s.stepUp(s.showKey)))
	mux.HandleFunc("POST /c/{company}/computer/{computer}/bitlocker-change", s.full(s.stepUp(s.keyChange)))
	mux.HandleFunc("POST /c/{company}/computer/{computer}/bios-password", s.full(s.stepUp(s.showComputerBIOSPassword)))
	mux.HandleFunc("POST /c/{company}/record/bios-password", s.full(s.stepUp(s.showRecordBIOSPassword)))
	mux.HandleFunc("POST /c/{company}/computer/{computer}/bios-password-change", s.full(s.stepUp(s.biosChange)))
	mux.HandleFunc("POST /c/{company}/computer/{computer}/lost", s.full(s.markLost))
	mux.HandleFunc("POST /c/{company}/computer/{computer}/found", s.full(s.markFound))
	mux.HandleFunc("POST /c/{company}/computer/{computer}/wake", s.full(s.wakeComputer))
	mux.HandleFunc("GET /c/{company}/inventory", s.full(s.inventoryPage))
	mux.HandleFunc("GET /c/{company}/jobs", s.full(s.jobsPage))
	mux.HandleFunc("GET /c/{company}/actions", s.full(s.actionRunsPage))
	mux.HandleFunc("GET /c/{company}/events", s.full(s.eventsPage))
	mux.HandleFunc("GET /c/{company}/compliance", s.full(s.compliancePage))
	mux.HandleFunc("GET /c/{company}/compliance.csv", s.full(s.complianceFile("csv")))
	mux.HandleFunc("GET /c/{company}/compliance.pdf", s.full(s.complianceFile("pdf")))
	mux.HandleFunc("GET /c/{company}/compliance/monthly/{file}", s.full(s.monthlyFile))
	mux.HandleFunc("POST /c/{company}/compliance/settings", s.full(s.saveCompliance))
	mux.HandleFunc("GET /c/{company}/billing", s.full(s.billingPage))
	mux.HandleFunc("GET /c/{company}/billing.csv", s.full(s.billingCSV))
	mux.HandleFunc("GET /c/{company}/retention", s.full(s.retentionPage))
	mux.HandleFunc("POST /c/{company}/retention", s.full(s.saveRetention))
	mux.HandleFunc("POST /c/{company}/state/audit", s.full(s.saveAuditKeep))
	mux.HandleFunc("GET /c/{company}/receivers", s.full(s.receiversPage))
	mux.HandleFunc("POST /c/{company}/receivers", s.full(s.stepUp(s.addReceiver)))
	mux.HandleFunc("POST /c/{company}/receivers/{receiver}/remove", s.full(s.stepUp(s.removeReceiver)))
	mux.HandleFunc("POST /c/{company}/receivers/{receiver}/test", s.full(s.testReceiver))
	mux.HandleFunc("POST /c/{company}/receivers/{receiver}/cert", s.full(s.stepUp(s.renewCert)))
	mux.HandleFunc("POST /c/{company}/receivers/{receiver}/headers", s.full(s.stepUp(s.setHeaders)))
	mux.HandleFunc("GET /c/{company}/tokens", s.full(s.tokensPage))
	mux.HandleFunc("POST /c/{company}/tokens", s.full(s.stepUp(s.makeToken)))
	mux.HandleFunc("POST /c/{company}/tokens/{token}/remove", s.full(s.stepUp(s.removeToken)))
	// SSO's connections (v1.3, requirement 20): a company's, and the owner's (ssoTarget tells them by the path)
	mux.HandleFunc("GET /c/{company}/sso", s.full(s.ssoPage))
	mux.HandleFunc("POST /c/{company}/sso", s.full(s.stepUp(s.ssoSet)))
	mux.HandleFunc("POST /c/{company}/sso/remove", s.full(s.stepUp(s.ssoRemove)))
	mux.HandleFunc("POST /c/{company}/sso/reread", s.full(s.stepUp(s.ssoReread)))
	mux.HandleFunc("POST /c/{company}/sso/domain", s.full(s.stepUp(s.ssoAskDomain)))
	mux.HandleFunc("POST /c/{company}/sso/domain/remove", s.full(s.stepUp(s.ssoRemoveDomain)))
	mux.HandleFunc("POST /c/{company}/sso/required", s.full(s.stepUp(s.ssoRequired)))
	mux.HandleFunc("GET /admin/sso", s.owner(s.ssoPage))
	mux.HandleFunc("POST /admin/sso", s.owner(s.ssoSet))
	mux.HandleFunc("POST /admin/sso/remove", s.owner(s.ssoRemove))
	mux.HandleFunc("POST /admin/sso/reread", s.owner(s.ssoReread))
	mux.HandleFunc("POST /admin/sso/domain", s.owner(s.ssoAskDomain))
	mux.HandleFunc("POST /admin/sso/domain/remove", s.owner(s.ssoRemoveDomain))
	mux.HandleFunc("POST /admin/sso/approve", s.owner(s.ssoApprove))
	mux.HandleFunc("POST /admin/sso/refuse", s.owner(s.ssoRefuse))
	mux.HandleFunc("GET /c/{company}/records", s.full(s.recordsPage))
	mux.HandleFunc("GET /c/{company}/records.csv", s.full(s.recordsCSV))
	mux.HandleFunc("POST /c/{company}/records/import", s.full(s.importRecords))
	mux.HandleFunc("POST /c/{company}/record/take", s.full(s.takeRecord))
	mux.HandleFunc("GET /c/{company}/employees.csv", s.full(s.employeesCSV))
	mux.HandleFunc("POST /c/{company}/employees/import", s.full(s.importEmployees))
	mux.HandleFunc("GET /c/{company}/record", s.full(s.recordPage))
	mux.HandleFunc("POST /c/{company}/record", s.full(s.saveRecord))
	mux.HandleFunc("POST /c/{company}/record/remove", s.full(s.removeRecord))
	mux.HandleFunc("GET /c/{company}/employees", s.full(s.employeesPage))
	mux.HandleFunc("GET /c/{company}/statistics", s.full(s.statisticsPage))
	mux.HandleFunc("GET /c/{company}/statistics/{employee}", s.full(s.personStatisticsPage))
	mux.HandleFunc("GET /c/{company}/statistics/export/{employee}", s.full(s.personStatisticsExport))
	// The employee's own (v1.5, part 44d): an invitation from their form, its link's page, their page and export
	mux.HandleFunc("POST /c/{company}/employee/{employee}/invite", s.full(s.inviteEmployee))
	mux.HandleFunc("GET /invite/{token}", s.invitePage)
	mux.HandleFunc("POST /invite/{token}", s.full(s.takeInvite))
	mux.HandleFunc("POST /invite/{token}/passkey/begin", s.invitePasskeyBegin)
	mux.HandleFunc("POST /invite/{token}/sso", s.inviteSSO)
	mux.HandleFunc("POST /invite/{token}/passkey/finish", s.invitePasskeyFinish)
	mux.HandleFunc("GET /c/{company}/statistics/me", s.full(s.ownStatisticsPage))
	mux.HandleFunc("GET /c/{company}/statistics/export/me", s.full(s.ownStatisticsExport))
	mux.HandleFunc("GET /c/{company}/computer/{computer}/statistics", s.full(s.computerStatisticsPage))
	mux.HandleFunc("GET /c/{company}/statistics/unit/{unit}", s.full(s.unitStatisticsPage))
	mux.HandleFunc("GET /c/{company}/statistics/site/{site}", s.full(s.siteStatisticsPage))
	mux.HandleFunc("GET /c/{company}/employee/{employee}", s.full(s.employeePage))
	mux.HandleFunc("POST /c/{company}/employee/{employee}", s.full(s.saveEmployee))
	mux.HandleFunc("POST /c/{company}/employee/{employee}/remove", s.full(s.removeEmployee))
	mux.HandleFunc("POST /c/{company}/employee/{employee}/leave", s.full(s.leaveEmployee))
	mux.HandleFunc("POST /c/{company}/employee/{employee}/give", s.full(s.giveComputer))
	mux.HandleFunc("POST /c/{company}/employee/{employee}/adopt", s.full(s.adoptAccounts))
	mux.HandleFunc("POST /c/{company}/employee/{employee}/reset", s.full(s.resetComputer))
	mux.HandleFunc("GET /c/{company}/employee/{employee}/giveto", s.full(s.giveTo))
	mux.HandleFunc("POST /c/{company}/employees/leavers-share", s.full(s.saveLeaversShare))
	mux.HandleFunc("GET /c/{company}/sites", s.full(s.sitesPage))
	mux.HandleFunc("GET /c/{company}/networks", s.full(s.networksPage))
	mux.HandleFunc("GET /c/{company}/network/{network}", s.full(s.networkPage))
	mux.HandleFunc("POST /c/{company}/network/{network}", s.full(s.saveNetwork))
	mux.HandleFunc("POST /c/{company}/network/{network}/state", s.full(s.stateNetwork))
	mux.HandleFunc("POST /c/{company}/network/{network}/discover", s.full(s.discoverNetwork))
	mux.HandleFunc("POST /c/{company}/network/{network}/device", s.full(s.markDevice))
	mux.HandleFunc("POST /c/{company}/network/{network}/watch", s.full(s.watchDevice))
	mux.HandleFunc("GET /c/{company}/network/{network}/watched/{device}", s.full(s.watchedPage))
	mux.HandleFunc("POST /c/{company}/network/{network}/watched/{device}/remove", s.full(s.unwatchDevice))
	mux.HandleFunc("POST /c/{company}/network/{network}/watched/{device}/snmp", s.full(s.setSNMP))
	mux.HandleFunc("POST /c/{company}/sites", s.full(s.saveSite))
	mux.HandleFunc("GET /c/{company}/alerts", s.full(s.alertsPage))
	mux.HandleFunc("POST /c/{company}/alerts/settings", s.full(s.saveAlerts))
	mux.HandleFunc("POST /c/{company}/alerts/webhook", s.full(s.stepUp(s.addWebhook)))
	mux.HandleFunc("POST /c/{company}/alerts/webhook/remove", s.full(s.stepUp(s.removeWebhook)))
	mux.HandleFunc("POST /c/{company}/alerts/test", s.full(s.testAlerts))
	mux.HandleFunc("POST /c/{company}/actions/run", s.full(s.startAction))
	mux.HandleFunc("GET /c/{company}/actions/{id}/{computer}/file", s.full(s.stepUp(s.actionFile)))
	mux.HandleFunc("GET /c/{company}/jobs/{job}", s.full(s.jobPage))
	mux.HandleFunc("POST /c/{company}/jobs/draft", s.full(s.jobDraft))
	mux.HandleFunc("POST /c/{company}/jobs/{job}/stop", s.full(s.jobStop))
	mux.HandleFunc("GET /c/{company}/audit.json", s.full(s.auditExport))
	// A company's export while its removal is announced (v1.3, requirement 26c): its data, and its recovery keys
	// after a passkey checked
	mux.HandleFunc("GET /c/{company}/export", s.full(s.exportPage))
	mux.HandleFunc("POST /c/{company}/export.zip", s.full(s.exportZip))
	mux.HandleFunc("POST /c/{company}/export/keys", s.full(s.stepUp(s.exportKeys)))
	mux.HandleFunc("GET /c/{company}/audit.csv", s.full(s.auditExport))
	mux.HandleFunc("POST /c/{company}/token", s.full(s.stepUp(s.newToken)))
	mux.HandleFunc("POST /c/{company}/token-end", s.full(s.endToken))
	mux.HandleFunc("POST /c/{company}/installer", s.full(s.stepUp(s.installer)))
	mux.HandleFunc("POST /c/{company}/computer-remove", s.full(s.removeComputer))
	mux.HandleFunc("POST /c/{company}/loki", s.full(s.stepUp(s.saveLoki)))
	mux.HandleFunc("POST /c/{company}/loki-clear", s.full(s.stepUp(s.clearLoki)))
	mux.HandleFunc("GET /c/{company}/member/{account}", s.full(s.memberRightsPage))
	mux.HandleFunc("POST /c/{company}/member/{account}", s.full(s.stepUp(s.saveMemberRights)))
	mux.HandleFunc("GET /c/{company}/state", s.full(s.statePage))
	mux.HandleFunc("POST /c/{company}/state/send", s.full(s.sendState))
	mux.HandleFunc("GET /c/{company}/state/groups", s.full(s.groupsPage))
	mux.HandleFunc("POST /c/{company}/state/groups/new", s.full(s.newGroup))
	mux.HandleFunc("POST /c/{company}/state/groups/rename", s.full(s.renameGroup))
	mux.HandleFunc("POST /c/{company}/state/groups/remove", s.full(s.removeGroup))
	mux.HandleFunc("POST /c/{company}/state/groups/defaults", s.full(s.setDefaults))
	mux.HandleFunc("POST /c/{company}/state/computer", s.full(s.setComputer))
	mux.HandleFunc("GET /c/{company}/state/lists", s.full(s.listsPage))
	mux.HandleFunc("GET /c/{company}/state/list", s.full(s.listPage))
	mux.HandleFunc("POST /c/{company}/state/list", s.full(s.saveList))
	mux.HandleFunc("POST /c/{company}/state/list/add", s.full(s.addFromCatalog))
	mux.HandleFunc("GET /c/{company}/state/rollouts", s.full(s.rolloutsPage))
	mux.HandleFunc("POST /c/{company}/state/rollouts/promote", s.full(s.promote))
	mux.HandleFunc("GET /c/{company}/state/scripts", s.full(s.scriptsPage))
	mux.HandleFunc("GET /c/{company}/state/script", s.full(s.scriptPage))
	mux.HandleFunc("POST /c/{company}/state/script", s.full(s.saveScript))
	mux.HandleFunc("POST /c/{company}/state/script/remove", s.full(s.removeScript))
	mux.HandleFunc("GET /c/{company}/state/library", s.full(s.libraryPage))
	mux.HandleFunc("GET /c/{company}/state/actions", s.full(s.actionsPage))
	mux.HandleFunc("POST /c/{company}/state/action", s.full(s.saveAction))
	mux.HandleFunc("POST /c/{company}/state/action/remove", s.full(s.removeAction))
	mux.HandleFunc("POST /c/{company}/state/wake", s.full(s.saveWake))
	mux.HandleFunc("POST /c/{company}/state/macs", s.full(s.takeMACs))
	mux.HandleFunc("GET /c/{company}/state/people", s.full(s.peoplePage))
	mux.HandleFunc("GET /c/{company}/state/person", s.full(s.personPage))
	mux.HandleFunc("POST /c/{company}/state/person", s.full(s.savePerson))
	mux.HandleFunc("POST /c/{company}/state/person/remove", s.full(s.removePerson))
	mux.HandleFunc("GET /c/{company}/state/secrets", s.full(s.secretsPage))
	mux.HandleFunc("POST /c/{company}/state/secrets/add", s.full(s.addSecret))
	mux.HandleFunc("POST /c/{company}/state/secrets/remove", s.full(s.removeSecret))
	mux.HandleFunc("GET /c/{company}/state/maintenance", s.full(s.maintenancePage))
	mux.HandleFunc("POST /c/{company}/state/maintenance", s.full(s.saveMaintenance))
	mux.HandleFunc("GET /c/{company}/state/activity", s.full(s.activityPage))
	mux.HandleFunc("POST /c/{company}/state/activity", s.full(s.saveActivity))
	mux.HandleFunc("POST /c/{company}/state/window", s.full(s.setWindow))
	mux.HandleFunc("GET /c/{company}/state/settings", s.full(s.settingsPage))
	mux.HandleFunc("POST /c/{company}/state/settings", s.full(s.saveSettings))
	mux.HandleFunc("GET /c/{company}/state/version", s.full(s.versionPage))
	mux.HandleFunc("POST /c/{company}/state/version/release", s.full(s.setRelease))
	mux.HandleFunc("POST /c/{company}/state/version/name", s.full(s.setVersion))
	mux.HandleFunc("POST /c/{company}/state/version/group", s.full(s.setGroupVersion))
	mux.HandleFunc("POST /c/{company}/state/version/group/remove", s.full(s.removeGroupVersion))
	mux.HandleFunc("POST /c/{company}/state/library/add", s.full(s.addLibrary))
	mux.HandleFunc("GET /c/{company}/state/wifi", s.full(s.wifiPage))
	mux.HandleFunc("POST /c/{company}/state/wifi", s.full(s.saveWifi))
	mux.HandleFunc("POST /c/{company}/state/wifi/remove", s.full(s.removeWifi))
	mux.HandleFunc("GET /c/{company}/state/vpn", s.full(s.vpnPage))
	mux.HandleFunc("POST /c/{company}/state/vpn", s.full(s.saveVpn))
	mux.HandleFunc("POST /c/{company}/state/vpn/remove", s.full(s.removeVpn))

	mux.HandleFunc("GET /admin", s.owner(s.admin))
	mux.HandleFunc("GET /admin/billing", s.owner(s.adminBillingPage))
	mux.HandleFunc("GET /admin/billing.csv", s.owner(s.adminBillingCSV))
	mux.HandleFunc("GET /admin/billing-computers.csv", s.owner(s.adminBillingComputers))
	mux.HandleFunc("GET /admin/retention", s.owner(s.adminRetentionPage))
	mux.HandleFunc("POST /admin/retention", s.owner(s.saveAdminRetention))
	mux.HandleFunc("POST /admin/company", s.owner(s.newCompany))
	mux.HandleFunc("POST /admin/company/removal", s.owner(s.announceRemoval))
	mux.HandleFunc("POST /admin/company/removal/withdraw", s.owner(s.withdrawRemoval))
	mux.HandleFunc("POST /admin/company/close", s.owner(s.closeCompany))
	mux.HandleFunc("POST /admin/company/reopen", s.owner(s.reopenCompany))
	mux.HandleFunc("POST /admin/invite", s.owner(s.invite))
	mux.HandleFunc("POST /admin/link", s.owner(s.newLink))
	mux.HandleFunc("POST /admin/account/remove", s.owner(s.removePasskeyOnly))
	mux.HandleFunc("POST /admin/member", s.owner(s.member))
	mux.HandleFunc("POST /admin/unlock", s.owner(s.unlock))

	cop := http.NewCrossOriginProtection()
	// A SAML provider posts its answer from its own site: checked by its signature and the browser's sign-in under way
	// instead (v1.3, requirement 20b)
	cop.AddInsecureBypassPattern("POST " + sso.SAMLACSPath)
	top := http.NewServeMux()
	top.Handle("/", cop.Handler(limitBody(mux)))
	api := &signapi.API{Store: s.Store, Auth: s.Auth, Log: s.Log, ClientAddr: s.clientAddr,
		PublicURL: func() string { return s.PublicURL }, FilesDir: func() string { return s.FilesDir },
		Notify: s.Hub.Notify}
	top.Handle(signapi.Prefix, api.Handler())
	tokens := &apiv1.API{Store: s.Store, Log: s.Log, ClientAddr: s.clientAddr, Now: s.Auth.Now}
	top.Handle(apiv1.Prefix, tokens.Handler())
	agents := &agentapi.API{Store: s.Store, Auth: s.Auth, Log: s.Log, Hub: &s.Hub, ClientAddr: s.clientAddr, Stop: s.stop,
		PublicURL: func() string { return s.PublicURL }, PollFor: func() time.Duration { return s.PollFor },
		FilesDir: func() string { return s.FilesDir }, LokiURL: func() string { return s.LokiURL },
		LokiClient: func() *http.Client { return s.LokiClient }, OwnLokiClient: s.targetClient,
		InventoryEvery: func() time.Duration { return s.InventoryEvery }, Reach: s.Reach}
	top.Handle(agentapi.Prefix, agents.Handler())
	return s.logged(headers(top))
}

// Stop tells the agents' long polls that the server shuts down: they answer at once, with nothing new.
func (s *Server) Stop() { s.stopOnce.Do(func() { close(s.stop) }) }

func (s *Server) healthz(w http.ResponseWriter, r *http.Request) {
	if err := s.Store.Pool.Ping(r.Context()); err != nil {
		http.Error(w, "database unreachable", http.StatusServiceUnavailable)
		return
	}
	fmt.Fprintln(w, "ok")
}

// headers sets the protections every response carries.
func headers(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; "+
			"img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), interest-cohort=()")
		h.Set("Cache-Control", "no-store")
		// The panel is https only (its cookie is Secure): no first visit over plain http to strip.
		h.Set("Strict-Transport-Security", "max-age=31536000")
		next.ServeHTTP(w, r)
	})
}

func limitBody(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		limit := int64(64 << 10)
		if r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/state/script") || strings.HasSuffix(r.URL.Path, "/state/list") ||
			strings.HasSuffix(r.URL.Path, "/jobs/draft")) {
			// A script or a list typed in a text box, as large as a file of the state may be, its letters %-escaped
			limit = 3*statements.MaxFile + 64<<10
		} else if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/state/version/release") {
			// A file given as the release's certificate: one too large (the agent's exe, picked by mistake) is read
			// and said not to be one, rather than refused before its form's token is read
			limit = 16 << 20
		} else if r.Method == http.MethodPost && (strings.HasSuffix(r.URL.Path, "/records/import") || strings.HasSuffix(r.URL.Path, "/employees/import")) {
			// A CSV file of records or employees (v1.3), and its form: one too large is read and said to be, rather than
			// refused before its form's token is read
			limit = 16 << 20
		} else if r.Method == http.MethodPost && r.URL.Path == sso.SAMLACSPath {
			// A SAML provider's answer: base64 of sso.SAMLResponseMax, %-escaped
			limit = 3*sso.SAMLResponseMax + 64<<10
		} else if r.Method == http.MethodPost && (r.URL.Path == "/admin/sso" || (strings.HasPrefix(r.URL.Path, "/c/") && strings.HasSuffix(r.URL.Path, "/sso"))) {
			// An SSO connection's form: a SAML provider's metadata pasted, 1 MB at most, %-escaped (v1.3, requirement 20b)
			limit = 3*sso.MaxMetadata + 64<<10
		} else if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/state/activity") {
			// The statistics' form: the notice in ten languages, 4100 characters each, %-escaped (v1.5, part 44e-2)
			limit = 1 << 20
		} else if r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/state/settings") {
			// The settings' form: up to 500 apps' patterns and 500 packages' 20 processes each, %-escaped
			limit = 4 << 20
		}
		r.Body = http.MaxBytesReader(w, r.Body, limit)
		next.ServeHTTP(w, r)
	})
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) { w.status = code; w.ResponseWriter.WriteHeader(code) }

// Unwrap lets http.ResponseController reach the connection (an upload moves its deadlines on).
func (w *statusWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

// logged logs each request, without the token of a setup link in its path.
func (s *Server) logged(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
		next.ServeHTTP(sw, r)
		s.Log.Info("request", "method", r.Method, "path", redact(r.URL.Path), "status", sw.status,
			"ms", time.Since(start).Milliseconds(), "address", s.clientAddr(r))
	})
}

// redact hides the token of a setup link or an employee's invitation in a path, wherever it is in it.
func redact(path string) string {
	for _, p := range []string{"/setup/", "/invite/"} {
		if i := strings.Index(path, p); i >= 0 {
			return path[:i] + p + "…"
		}
	}
	return path
}

func (s *Server) trusted(a netip.Addr) bool {
	for _, p := range s.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// clientAddr is the address of the browser. It is the connection's, unless that is a trusted proxy: then
// X-Forwarded-For (all its lines) is read from the right, past every trusted proxy, to the first address that
// isn't one. An entry that isn't an address ends the walk at the proxy that wrote it.
func (s *Server) clientAddr(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	peer, err := netip.ParseAddr(host)
	if err != nil {
		return host
	}
	addr := peer.Unmap()
	if !s.trusted(addr) {
		return addr.String()
	}
	var hops []string
	for _, line := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(line, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		hop, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		addr = hop.Unmap()
		if !s.trusted(addr) {
			break
		}
	}
	return addr.String()
}

// --- sessions

func (s *Server) setCookie(w http.ResponseWriter, token string, maxAge time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: token, Path: "/", MaxAge: int(maxAge.Seconds()),
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func (s *Server) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: CookieName, Value: "", Path: "/", MaxAge: -1,
		Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode})
}

func token(r *http.Request) string {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

// csrf is the session's CSRF token: derived from the session token, which a page from another site can't read.
func csrf(sessionToken string) string {
	h := sha256.Sum256([]byte("wmanager csrf\x00" + sessionToken))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// csrfOK checks a form's token, or, for the passkeys' JSON requests, the X-CSRF-Token header.
func csrfOK(r *http.Request) bool {
	t := token(r)
	got := r.Header.Get("X-CSRF-Token")
	if got == "" && !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		got = r.PostFormValue("csrf")
	}
	return t != "" && subtle.ConstantTimeCompare([]byte(got), []byte(csrf(t))) == 1
}

type handler func(w http.ResponseWriter, r *http.Request, ses auth.Session)

// full needs a session with the second factor given; a form also needs its CSRF token.
func (s *Server) full(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ses, err := s.Auth.Lookup(r.Context(), token(r))
		if err != nil || !ses.Full {
			if isJSON(r) {
				jsonOut(w, http.StatusUnauthorized, []byte(`{"error":"signin"}`))
				return
			}
			if r.Method == http.MethodGet {
				http.Redirect(w, r, "/signin", http.StatusSeeOther)
				return
			}
			s.fail(w, r, http.StatusForbidden, "error.forbidden")
			return
		}
		if r.Method == http.MethodPost && strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data") {
			// A file given (a CSV file, a certificate), signed in: it comes for as long as it takes (transfer.go)
			r.Body = newPacedBody(w, r.Body)
		}
		if r.Method == http.MethodPost && !csrfOK(r) {
			if isJSON(r) {
				jsonOut(w, http.StatusForbidden, []byte(`{"error":"forbidden"}`))
				return
			}
			s.fail(w, r, http.StatusForbidden, "error.forbidden")
			return
		}
		// A company that requires SSO opens only as auth.Opens says (v1.3, requirement 20a)
		if company := r.PathValue("company"); company != "" && !s.opens(w, r, ses, company) {
			return
		}
		h(w, r, ses)
	}
}

// isJSON tells a request of passkey.js, which wants JSON answers, also when the session has ended.
func isJSON(r *http.Request) bool {
	return strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")
}

func (s *Server) owner(h handler) http.HandlerFunc {
	return s.full(func(w http.ResponseWriter, r *http.Request, ses auth.Session) {
		if !ses.IsOwner {
			s.fail(w, r, http.StatusNotFound, "error.notfound")
			return
		}
		h(w, r, ses)
	})
}

// passwordStep needs a session at the password step.
func (s *Server) passwordStep(h handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ses, err := s.Auth.Lookup(r.Context(), token(r))
		if err != nil {
			if isJSON(r) {
				jsonOut(w, http.StatusUnauthorized, []byte(`{"error":"signin"}`))
				return
			}
			http.Redirect(w, r, "/signin", http.StatusSeeOther)
			return
		}
		if ses.Full {
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost && !csrfOK(r) {
			if isJSON(r) {
				jsonOut(w, http.StatusForbidden, []byte(`{"error":"forbidden"}`))
				return
			}
			s.fail(w, r, http.StatusForbidden, "error.forbidden")
			return
		}
		h(w, r, ses)
	}
}

// --- rendering

// Page is what every template gets.
type Page struct {
	Lang  string
	Langs []string
	Path  string
	// LangBase is the address with its query but lang, ready for lang=: the links that change the language keep
	// the rest of the address (a group's list, say)
	LangBase template.URL
	NoLang   bool // no links to change the language: the page is an answer to a form, or shows a secret once
	CSRF     string
	Session  *auth.Session
	Error    string
	Data     any
	// PasskeyAlone: the sign-in page offers an employee's passkey alone (the panel knowing its address; v1.5, 44d-2)
	PasskeyAlone bool
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, ses *auth.Session, p Page) {
	t, ok := s.pages[name]
	if !ok {
		http.Error(w, "no such page", http.StatusInternalServerError)
		return
	}
	lang := s.language(w, r)
	p.Lang, p.Langs, p.Path, p.Session = lang, languages, r.URL.Path, ses
	p.LangBase = template.URL(r.URL.EscapedPath() + "?")
	if q := r.URL.Query(); len(q) > 0 {
		if q.Del("lang"); len(q) > 0 {
			p.LangBase = template.URL(r.URL.EscapedPath() + "?" + q.Encode() + "&")
		}
	}
	if r.Method != http.MethodGet {
		p.NoLang = true
	}
	if tok := token(r); tok != "" {
		p.CSRF = csrf(tok)
	}
	if name == "signin" {
		_, rpErr := s.rp()
		p.PasskeyAlone = rpErr == nil
	}
	t, err := t.Clone()
	if err == nil {
		t = t.Funcs(template.FuncMap{"t": func(key string, args ...any) string { return translate(lang, key, args...) },
			"tm":         func(kept string) string { return keptMessage(lang, kept) },
			"alerttext":  func(a alerts.Alert) string { return AlertText(lang, a) },
			"eventtext":  func(e events.Stored) string { return EventText(lang, e) },
			"resulttext": func(res compliance.Result) string { return ResultText(lang, res) }})
	}
	var buf bytes.Buffer
	if err == nil {
		err = t.ExecuteTemplate(&buf, "layout.html", p)
	}
	if err != nil {
		s.Log.Error("template", "page", name, "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	w.Write(buf.Bytes())
}

func (s *Server) fail(w http.ResponseWriter, r *http.Request, status int, key string) {
	s.render(w, r, status, "error", nil, Page{Error: key})
}

func (s *Server) internal(w http.ResponseWriter, r *http.Request, err error) {
	s.Log.Error("internal error", "path", redact(r.URL.Path), "err", err)
	s.fail(w, r, http.StatusInternalServerError, "error.internal")
}

// authError is the message for an error of sign-in.
func authError(err error) (int, string) {
	switch {
	case errors.Is(err, auth.ErrSignIn):
		return http.StatusUnauthorized, "error.signin"
	case errors.Is(err, auth.ErrCode):
		return http.StatusUnauthorized, "error.code"
	case errors.Is(err, auth.ErrLocked):
		return http.StatusForbidden, "error.locked"
	case errors.Is(err, auth.ErrTooMany):
		return http.StatusTooManyRequests, "error.toomany"
	case errors.Is(err, auth.ErrNoSetup):
		return http.StatusNotFound, "error.setup"
	case errors.Is(err, auth.ErrWeakPassword):
		return http.StatusBadRequest, "error.weak"
	case errors.Is(err, auth.ErrNoSession), errors.Is(err, auth.ErrWrongStage):
		return http.StatusUnauthorized, "error.session"
	}
	return http.StatusInternalServerError, ""
}

// --- sign-in

func (s *Server) signinPage(w http.ResponseWriter, r *http.Request) {
	s.render(w, r, http.StatusOK, "signin", nil, Page{})
}

func (s *Server) signin(w http.ResponseWriter, r *http.Request) {
	// The e-mail without a password: a domain of an SSO connection goes to its provider (v1.3, requirement 20a)
	if r.PostFormValue("password") == "" {
		s.ssoStart(w, r, r.PostFormValue("email"), "", false)
		return
	}
	tok, err := s.Auth.SignIn(r.Context(), s.clientAddr(r), r.PostFormValue("email"), r.PostFormValue("password"))
	if err != nil {
		status, key := authError(err)
		if key == "" {
			s.internal(w, r, err)
			return
		}
		s.render(w, r, status, "signin", nil, Page{Error: key})
		return
	}
	s.setCookie(w, tok, auth.PasswordStage)
	ses, err := s.Auth.Lookup(r.Context(), tok)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	next := "/signin/code"
	if !ses.HasTOTP {
		next = "/signin/totp"
	}
	http.Redirect(w, r, next, http.StatusSeeOther)
}

func (s *Server) codePage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	if !ses.HasTOTP {
		http.Redirect(w, r, "/signin/totp", http.StatusSeeOther)
		return
	}
	s.renderCode(w, r, http.StatusOK, "")
}

// renderCode shows the page of the second factor, with the passkey button when the account has a passkey (and
// the panel knows its own address, which passkeys need).
func (s *Server) renderCode(w http.ResponseWriter, r *http.Request, status int, errKey string) {
	has := false
	if rp, err := s.rp(); err == nil {
		if has, err = s.Auth.HasPasskeys(r.Context(), rp, token(r)); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	s.render(w, r, status, "code", nil, Page{Error: errKey, Data: has})
}

func (s *Server) code(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	full, err := s.Auth.SecondFactor(r.Context(), s.clientAddr(r), token(r), r.PostFormValue("code"))
	if errors.Is(err, auth.ErrNeedsTOTP) {
		http.Redirect(w, r, "/signin/totp", http.StatusSeeOther)
		return
	}
	if err != nil {
		status, key := authError(err)
		if key == "" {
			s.internal(w, r, err)
			return
		}
		s.renderCode(w, r, status, key)
		return
	}
	s.setCookie(w, full, auth.SessionMax)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// TOTPPage is the data of the page that sets up TOTP.
type TOTPPage struct {
	QR     template.HTML
	Secret string
}

func (s *Server) totpPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	if ses.HasTOTP {
		http.Redirect(w, r, "/signin/code", http.StatusSeeOther)
		return
	}
	s.showTOTP(w, r, http.StatusOK, "")
}

// showTOTP shows the secret this session is offered (the same one again after a wrong code).
func (s *Server) showTOTP(w http.ResponseWriter, r *http.Request, status int, errKey string) {
	otpauth, err := s.Auth.BeginTOTP(r.Context(), token(r))
	switch {
	case errors.Is(err, auth.ErrHasTOTP):
		http.Redirect(w, r, "/signin/code", http.StatusSeeOther)
		return
	case errors.Is(err, auth.ErrLocked):
		s.fail(w, r, http.StatusForbidden, "error.lockedsetup")
		return
	case err != nil:
		st, key := authError(err)
		if key == "" {
			s.internal(w, r, err)
			return
		}
		s.fail(w, r, st, key)
		return
	}
	qr, secret, err := totpQR(otpauth)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	// The secret is on the page: no links that would load it again.
	s.render(w, r, status, "totp", nil, Page{Error: errKey, NoLang: true, Data: TOTPPage{QR: qr, Secret: secret}})
}

func (s *Server) totp(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	full, codes, err := s.Auth.ConfirmTOTP(r.Context(), s.clientAddr(r), token(r), r.PostFormValue("code"))
	switch {
	case errors.Is(err, auth.ErrHasTOTP):
		http.Redirect(w, r, "/signin/code", http.StatusSeeOther)
		return
	case errors.Is(err, auth.ErrNoSuchSecret):
		http.Redirect(w, r, "/signin/totp", http.StatusSeeOther)
		return
	case errors.Is(err, auth.ErrCode):
		s.showTOTP(w, r, http.StatusUnauthorized, "error.code")
		return
	case errors.Is(err, auth.ErrLocked):
		// No recovery codes exist yet while the second factor is set up.
		s.fail(w, r, http.StatusForbidden, "error.lockedsetup")
		return
	case err != nil:
		status, key := authError(err)
		if key == "" {
			s.internal(w, r, err)
			return
		}
		s.fail(w, r, status, key)
		return
	}
	s.setCookie(w, full, auth.SessionMax)
	// Shown once, straight in this response; never stored or sent again.
	s.render(w, r, http.StatusOK, "recovery", nil, Page{Data: codes})
}

func (s *Server) setupPage(w http.ResponseWriter, r *http.Request) {
	email, err := s.Auth.SetupEmail(r.Context(), r.PathValue("token"))
	if err != nil {
		status, key := authError(err)
		if key == "" {
			s.internal(w, r, err)
			return
		}
		s.fail(w, r, status, key)
		return
	}
	s.render(w, r, http.StatusOK, "setup", nil, Page{Data: email})
}

func (s *Server) setup(w http.ResponseWriter, r *http.Request) {
	tok := r.PathValue("token")
	email, err := s.Auth.SetupEmail(r.Context(), tok)
	if err == nil && r.PostFormValue("password") != r.PostFormValue("again") {
		s.render(w, r, http.StatusBadRequest, "setup", nil, Page{Data: email, Error: "password.mismatch"})
		return
	}
	var session string
	if err == nil {
		session, err = s.Auth.CompleteSetup(r.Context(), s.clientAddr(r), tok, r.PostFormValue("password"))
	}
	if err != nil {
		status, key := authError(err)
		if key == "" {
			s.internal(w, r, err)
			return
		}
		if errors.Is(err, auth.ErrWeakPassword) {
			s.render(w, r, status, "setup", nil, Page{Data: email, Error: key})
			return
		}
		s.fail(w, r, status, key)
		return
	}
	s.setCookie(w, session, auth.PasswordStage)
	http.Redirect(w, r, "/signin/totp", http.StatusSeeOther)
}

func (s *Server) signout(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	if err := s.Auth.SignOut(r.Context(), token(r)); err != nil {
		s.internal(w, r, err)
		return
	}
	s.clearCookie(w)
	http.Redirect(w, r, "/signin", http.StatusSeeOther)
}

// --- the companies

func (s *Server) home(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	cs, err := accounts.CompaniesOf(r.Context(), s.Store, ses.AccountID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p := HomePage{Companies: cs}
	if p.Own, err = records.BoundCompanies(r.Context(), s.Store, ses.AccountID); err != nil {
		s.internal(w, r, err)
		return
	}
	// An invitation opened while signed out, led back to (v1.5, part 44d)
	if c, err := r.Cookie(inviteCookie); err == nil && c.Value != "" {
		if i, err := records.InvitationOf(r.Context(), s.Store, c.Value, s.Auth.Now()); err == nil && i.Email == ses.Email {
			p.Invitation, p.InviteToken = &i, c.Value
		}
	}
	s.render(w, r, http.StatusOK, "home", &ses, Page{Data: p})
}

// HomePage is the home page: the account's companies, those it sees its own statistics in (v1.5, part 44d), and an
// invitation opened while signed out.
type HomePage struct {
	Companies   []accounts.Company
	Own         []records.Bound
	Invitation  *records.Invitation
	InviteToken string
}

// CompanyPage is the data of a company's page.
type CompanyPage struct {
	Chain       *chains.Summary
	ChainBroken string
	Company     accounts.Company
	IsAdmin     bool
	Members     []accounts.Member
	Breakglass  []string                           // the accounts for a provider that is down, when the company requires SSO
	Rights      map[string]statements.MemberRights // the people's rights in the panel, by account (for an administrator)
	Computers   []computers.Computer
	Alerts      int               // the open alerts of the computers shown
	Statistics  bool              // the account sees statistics of use (an administrator, or the right in a unit)
	Tokens      []computers.Token // for an administrator
	NewToken    string            // an enrollment token just made, shown once
	TokenError  string
	HasAgent    bool      // the release's agent is there: installers can be made
	NewRelease  string    // a release newer than the newest state's version, signed with its release certificate
	Logs        bool      // the server passes the computers' logs to Loki, in the company's tenant (its id)
	OwnLoki     *loki.Own // the company's own Loki, where its logs go instead (for an administrator)
	LokiForm    LokiForm  // the own Loki's form as typed, after an error
	LokiError   string    // why the own Loki wasn't kept: a message's key
	LokiWhy     string    // and what Loki said
	LokiSaved   bool      // kept, the test line through
	LokiCleared bool
	Ended       bool           // a member's sessions just ended
	Entries     []audit.Record // newest first, at most 100
	Total       int64
	Anchor      *audit.Anchor // the last entry cut off the chain's start, nil when none (v1.3, requirement 26b)
	Head        string
	Broken      string
	Checked     time.Time // when the chain was last checked whole (audit.Show)
}

// LokiForm is a company's own Loki as typed (never its token).
type LokiForm struct{ URL, User string }

// saveLoki keeps the company's own Loki (Grafana Cloud's, say) once a test line went through, as one of its
// administrators asks: its computers' logs go there instead of the server's Loki.
func (s *Server) saveLoki(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	form := LokiForm{URL: r.PostFormValue("url"), User: strings.TrimSpace(r.PostFormValue("user"))}
	err = loki.SetOwn(r.Context(), s.Store, s.targetClient(), ses.AccountID, c.ID, form.URL, form.User,
		strings.TrimSpace(r.PostFormValue("token")), s.Auth.Now())
	switch {
	case errors.Is(err, loki.ErrNotAdmin), errors.Is(err, chains.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, loki.ErrBadOwn):
		s.companyPage(w, r, ses, CompanyPage{LokiForm: form, LokiError: "company.lokibad"})
	case errors.Is(err, loki.ErrTest):
		s.Log.Warn("a company's own Loki refused the test line", "company", c.ID, "err", err)
		s.companyPage(w, r, ses, CompanyPage{LokiForm: form, LokiError: "company.lokitestfailed",
			LokiWhy: strings.TrimPrefix(err.Error(), loki.ErrTest.Error()+": ")})
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"?loki=saved#logs", http.StatusSeeOther)
	}
}

// clearLoki forgets the company's own Loki: its logs go to the server's again.
func (s *Server) clearLoki(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	switch err := loki.ClearOwn(r.Context(), s.Store, ses.AccountID, c.ID); {
	case errors.Is(err, loki.ErrNotAdmin), errors.Is(err, chains.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID+"?loki=cleared#logs", http.StatusSeeOther)
	}
}

// targetClient is the client for an address a company's administrators gave (its own Loki): LokiClient's, to public
// addresses only unless PrivateTargets (safehttp.Guard), made again when either changes.
func (s *Server) targetClient() *http.Client {
	s.targetMu.Lock()
	defer s.targetMu.Unlock()
	if s.target == nil || s.targetOf != s.LokiClient || s.targetPrivate != s.PrivateTargets {
		s.target, s.targetOf, s.targetPrivate = safehttp.Guard(s.LokiClient, s.PrivateTargets), s.LokiClient, s.PrivateTargets
	}
	return s.target
}

// companyOf finds the company among the account's own: another company's id is "not found", the same as one
// that doesn't exist.
func (s *Server) companyOf(r *http.Request, ses auth.Session) (accounts.Company, bool, error) {
	cs, err := accounts.CompaniesOf(r.Context(), s.Store, ses.AccountID)
	if err != nil {
		return accounts.Company{}, false, err
	}
	for _, c := range cs {
		if c.ID == r.PathValue("company") {
			return c, true, nil
		}
	}
	return accounts.Company{}, false, nil
}

func (s *Server) company(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.companyPage(w, r, ses, CompanyPage{})
}

// companyPage shows a company's page, with what a form of it adds (an enrollment token made, an error).
func (s *Server) companyPage(w http.ResponseWriter, r *http.Request, ses auth.Session, p CompanyPage) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	members, err := accounts.Members(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	who := store.Who{Account: ses.AccountID}
	p.Company, p.Members, p.IsAdmin = c, members, c.Role == "admin"
	p.Ended = r.URL.Query().Get("ended") == "1"
	if p.Breakglass, err = s.Auth.BreakglassIn(r.Context(), c.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	if p.Computers, err = computers.List(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
		s.internal(w, r, err)
		return
	}
	sc, err := statements.ScopeOf(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p.Computers = slices.DeleteFunc(p.Computers, func(pc computers.Computer) bool { return !sc.May(statements.RightData, pc.ID) })
	p.Statistics = sc.Any(statements.RightStatistics)
	sees, err := s.seesNetwork(r, ses, c)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	open, _, err := alerts.List(r.Context(), s.Store, ses.AccountID, c.ID, func(pc string) bool { return sc.May(statements.RightData, pc) },
		sees, s.Auth.Now(), 0)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	p.Alerts = len(open)
	if p.IsAdmin {
		if p.Rights, err = statements.MemberRightsOf(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
			s.internal(w, r, err)
			return
		}
		if p.Tokens, err = computers.Tokens(r.Context(), s.Store, ses.AccountID, c.ID, s.Auth.Now()); err != nil {
			s.internal(w, r, err)
			return
		}
		p.HasAgent = s.agentExe() != "" && s.PublicURL != ""
		p.Logs = s.LokiURL != ""
		if p.OwnLoki, err = loki.OwnOf(r.Context(), s.Store, ses.AccountID, c.ID); err != nil {
			s.internal(w, r, err)
			return
		}
		q := r.URL.Query()
		p.LokiSaved, p.LokiCleared = q.Get("loki") == "saved", q.Get("loki") == "cleared"
		if st, err := s.newestState(r, ses, c.ID); err == nil && st != nil {
			if i, ok, err := releases.Newest(r.Context(), s.Store, st.Release, st.Version.Name); err == nil && ok {
				p.NewRelease = i.Tag
			}
		}
	}
	p.Chain, err = chains.Summarize(r.Context(), s.Store, ses.AccountID, c.ID)
	switch {
	case errors.Is(err, chains.ErrBroken):
		p.ChainBroken = err.Error()
	case err != nil:
		s.internal(w, r, err)
		return
	}
	// The newest 100 entries, as stored (so that a break can be seen), and the check of the chain: whole once in
	// audit.CheckWholeEvery, the entries added since at each view
	shown, err := audit.Show(r.Context(), s.Store, who, audit.CompanyChain(c.ID), 100)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if shown.Broken != nil {
		p.Broken = shown.Broken.Error()
	} else {
		p.Head = fmt.Sprintf("%d:%x", shown.Head.Seq, shown.Head.Hash)
	}
	p.Anchor, p.Total, p.Entries, p.Checked = shown.Anchor, shown.Total, shown.Entries, shown.Checked
	status := http.StatusOK
	if p.LokiError != "" {
		status = http.StatusBadRequest
	}
	s.render(w, r, status, "company", &ses, Page{Data: p, NoLang: p.NewToken != ""})
}

// newToken makes an enrollment token for the company, shown once on its page.
func (s *Server) newToken(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	days, err1 := strconv.Atoi(r.PostFormValue("days"))
	uses, err2 := strconv.Atoi(r.PostFormValue("uses"))
	if err1 != nil || err2 != nil {
		s.companyPage(w, r, ses, CompanyPage{TokenError: "company.tokenlimits"})
		return
	}
	c, ok, err := s.companyOf(r, ses)
	if err != nil || !ok {
		s.company(w, r, ses)
		return
	}
	token, err := computers.CreateToken(r.Context(), s.Store, ses.AccountID, c.ID, time.Duration(days)*24*time.Hour, uses, s.Auth.Now())
	switch {
	case errors.Is(err, computers.ErrTokenLimits):
		s.companyPage(w, r, ses, CompanyPage{TokenError: "company.tokenlimits"})
	case errors.Is(err, computers.ErrNotAdmin), errors.Is(err, computers.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case err != nil:
		s.internal(w, r, err)
	default:
		s.companyPage(w, r, ses, CompanyPage{NewToken: token})
	}
}

// MaxAgent is the largest agent exe the panel tags.
const MaxAgent = 128 << 20

// agentExe is the release's signed agent the panel tags, or "" when there is none.
func (s *Server) agentExe() string {
	if s.AgentDir == "" {
		return ""
	}
	p := filepath.Join(s.AgentDir, "wmanager-agent.exe")
	if fi, err := os.Stat(p); err != nil || !fi.Mode().IsRegular() || fi.Size() > MaxAgent {
		return ""
	}
	return p
}

// installer makes a company's installer: a new enrollment token (for so many days and computers), and the release's
// signed agent with a tag of the server's address, the token and the company's admin chain, which the agent checks
// against the fingerprint typed at the computer. The token is in the file only: end it on the page if the file is
// lost.
func (s *Server) installer(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	days, err1 := strconv.Atoi(r.PostFormValue("days"))
	uses, err2 := strconv.Atoi(r.PostFormValue("uses"))
	if err1 != nil || err2 != nil {
		s.companyPage(w, r, ses, CompanyPage{TokenError: "company.tokenlimits"})
		return
	}
	c, ok, err := s.companyOf(r, ses)
	if err != nil || !ok {
		s.company(w, r, ses)
		return
	}
	if c.Role != "admin" {
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	exe := s.agentExe()
	if exe == "" || s.PublicURL == "" {
		s.companyPage(w, r, ses, CompanyPage{TokenError: "company.noagent"})
		return
	}
	lists, err := chains.Load(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if len(lists) == 0 {
		s.companyPage(w, r, ses, CompanyPage{TokenError: "company.installernochain"})
		return
	}
	pe, err := os.ReadFile(exe)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	tagged, err := computers.MakeInstaller(r.Context(), s.Store, ses.AccountID, c.ID, c.Name, s.PublicURL, lists, pe,
		time.Duration(days)*24*time.Hour, uses, s.Auth.Now())
	switch {
	case errors.Is(err, computers.ErrTokenLimits):
		s.companyPage(w, r, ses, CompanyPage{TokenError: "company.tokenlimits"})
		return
	case errors.Is(err, computers.ErrNotAdmin), errors.Is(err, computers.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	case err != nil:
		s.internal(w, r, err)
		return
	}
	w.Header().Set("Content-Type", "application/vnd.microsoft.portable-executable")
	w.Header().Set("Content-Disposition", `attachment; filename="wmanager-agent-`+fileSafe(c.Name)+`.exe"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(tagged)))
	newPacedWriter(w).Write(tagged) // up to MaxAgent: for as long as the browser takes (transfer.go)
}

// fileSafe is a name for a downloaded file's name: letters and digits of ASCII, others as "-".
func fileSafe(name string) string {
	b := []byte(name)
	for i, c := range b {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			b[i] = '-'
		}
	}
	if len(b) > 40 {
		b = b[:40]
	}
	return string(b)
}

// endToken ends an enrollment token of the company.
func (s *Server) endToken(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.companyChange(w, r, ses, func(company string) error {
		return computers.EndToken(r.Context(), s.Store, ses.AccountID, company, r.PostFormValue("token"), s.Auth.Now())
	})
}

// removeComputer removes a computer of the company: it can't ask the server for anything any more.
func (s *Server) removeComputer(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.companyChange(w, r, ses, func(company string) error {
		return computers.Remove(r.Context(), s.Store, ses.AccountID, company, r.PostFormValue("computer"))
	})
}

// companyChange makes a change of the company by one of its administrators, then shows its page again.
func (s *Server) companyChange(w http.ResponseWriter, r *http.Request, ses auth.Session, change func(company string) error) {
	c, ok, err := s.companyOf(r, ses)
	if err == nil && !ok {
		err = computers.ErrNotMember
	}
	if err == nil {
		err = change(c.ID)
	}
	switch {
	case errors.Is(err, computers.ErrNotAdmin), errors.Is(err, computers.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case errors.Is(err, computers.ErrNoToken), errors.Is(err, computers.ErrNoComputer):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case err != nil:
		s.internal(w, r, err)
	default:
		http.Redirect(w, r, "/c/"+c.ID, http.StatusSeeOther)
	}
}

func (s *Server) auditExport(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	// The entries as stored, with their stored hashes: a broken chain is exported too, which is when it is needed.
	// Each is written as it is read, none of the chain held, at the browser's pace (transfer.go): the connection's
	// read and write deadlines, which would end the request's context and the reading with it at the server's
	// ReadTimeout, and cut the answer at its WriteTimeout, are moved on as it goes (a browser gone still ends it).
	asCSV := strings.HasSuffix(r.URL.Path, ".csv")
	out := &auditOut{w: newPacedWriter(w), begin: func() {
		name, kind := "audit-"+c.ID+".jsonl", "application/jsonl; charset=utf-8"
		if asCSV {
			name, kind = "audit-"+c.ID+".csv", "text/csv; charset=utf-8"
		}
		w.Header().Set("Content-Type", kind)
		w.Header().Set("Content-Disposition", `attachment; filename="`+name+`"`)
	}}
	err = audit.Export(r.Context(), s.Store, store.Who{Account: ses.AccountID}, audit.CompanyChain(c.ID), asCSV, out)
	switch {
	case err != nil && !out.begun: // nothing written yet: still a page
		s.internal(w, r, err)
	case err != nil:
		s.Log.Error("the audit log's export", "company", c.ID, "err", err)
		panic(http.ErrAbortHandler) // (the connection broken off: not a file cut short that looks whole)
	case !out.begun: // nothing to write
		out.begin()
	}
}

// auditOut is an export's answer, whose headers are set when its first bytes are written.
type auditOut struct {
	w     io.Writer
	begin func()
	begun bool
}

func (o *auditOut) Write(b []byte) (int, error) {
	if !o.begun {
		o.begun = true
		o.begin()
	}
	return o.w.Write(b)
}

// --- the owner of the server

// AdminPage is the data of the owner's page.
type AdminPage struct {
	Companies []accounts.Company
	Accounts  []accounts.AccountInfo
	Entries   []audit.Record // of the server's chain, newest first, at most 50
	Link      string         // a setup link just made, shown once
	LinkFor   string
	Roles     []string
	Ended     bool   // an account's sessions just ended
	CloseMin  string // the earliest closing date of a company's removal announced today, and the latest
	CloseMax  string
	Now       time.Time // the server's time: a company announced closes from its date on
}

func (s *Server) adminPage(w http.ResponseWriter, r *http.Request, ses auth.Session, status int, p Page) {
	by := accounts.Actor{AccountID: ses.AccountID}
	data, _ := p.Data.(AdminPage)
	data.Ended = r.URL.Query().Get("ended") == "1"
	var err error
	if data.Companies, err = accounts.AllCompanies(r.Context(), s.Store, by); err == nil {
		data.Accounts, err = accounts.List(r.Context(), s.Store, by)
	}
	if err == nil { // the newest 50, as stored
		data.Entries, err = audit.Tail(r.Context(), s.Store, store.Who{Account: ses.AccountID}, audit.ServerChain, 50)
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	data.Roles = []string{accounts.RoleAdmin, accounts.RolePerson}
	today := s.Auth.Now().UTC()
	data.CloseMin = today.AddDate(0, 0, accounts.MinCloseDays).Format(time.DateOnly)
	data.CloseMax = today.AddDate(0, 0, accounts.MaxCloseDays).Format(time.DateOnly)
	data.Now = today
	p.Data = data
	s.render(w, r, status, "admin", &ses, p)
}

func (s *Server) admin(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.adminPage(w, r, ses, http.StatusOK, Page{})
}

// accountsError is the message for an error of the accounts package.
func accountsError(err error) (int, string) {
	switch {
	case errors.Is(err, accounts.ErrExists):
		return http.StatusConflict, "error.exists"
	case errors.Is(err, accounts.ErrBadEmail), errors.Is(err, accounts.ErrBadName), errors.Is(err, accounts.ErrBadRole),
		errors.Is(err, accounts.ErrNoAccount), errors.Is(err, accounts.ErrNoCompany):
		return http.StatusBadRequest, "error.badinput"
	case errors.Is(err, accounts.ErrNotOwner):
		return http.StatusForbidden, "error.forbidden"
	case errors.Is(err, accounts.ErrNotPending):
		return http.StatusConflict, "error.notpending"
	case errors.Is(err, accounts.ErrSSOAccount):
		return http.StatusConflict, "error.ssoaccount"
	case errors.Is(err, accounts.ErrPasskeyOnly):
		return http.StatusConflict, "error.passkeyonly"
	case errors.Is(err, accounts.ErrCloseDate):
		return http.StatusBadRequest, "error.closedate"
	case errors.Is(err, accounts.ErrNotAnnounced):
		return http.StatusConflict, "error.notannounced"
	case errors.Is(err, accounts.ErrClosed):
		return http.StatusConflict, "error.closed"
	case errors.Is(err, accounts.ErrCloseName):
		return http.StatusBadRequest, "error.closename"
	case errors.Is(err, accounts.ErrRemoveEmail):
		return http.StatusBadRequest, "error.removeemail"
	case errors.Is(err, accounts.ErrNotYet):
		return http.StatusConflict, "error.closenotyet"
	}
	return http.StatusInternalServerError, ""
}

func (s *Server) afterAdmin(w http.ResponseWriter, r *http.Request, ses auth.Session, err error) {
	if err != nil {
		status, key := accountsError(err)
		if key == "" {
			s.internal(w, r, err)
			return
		}
		s.adminPage(w, r, ses, status, Page{Error: key})
		return
	}
	http.Redirect(w, r, "/admin", http.StatusSeeOther)
}

func (s *Server) newCompany(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	_, err := accounts.CreateCompany(r.Context(), s.Store, accounts.Actor{AccountID: ses.AccountID},
		strings.TrimSpace(r.PostFormValue("name")))
	s.afterAdmin(w, r, ses, err)
}

// announceRemoval announces a company's removal with the closing date typed, or changes the date (v1.3,
// requirement 26c).
func (s *Server) announceRemoval(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	on, err := time.Parse(time.DateOnly, r.PostFormValue("close_on"))
	if err != nil {
		s.adminPage(w, r, ses, http.StatusBadRequest, Page{Error: "error.closedate"})
		return
	}
	s.afterAdmin(w, r, ses, accounts.AnnounceRemoval(r.Context(), s.Store, accounts.Actor{AccountID: ses.AccountID},
		r.PostFormValue("company"), on, s.Auth.Now()))
}

// withdrawRemoval withdraws a company's removal announced.
func (s *Server) withdrawRemoval(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.afterAdmin(w, r, ses, accounts.WithdrawRemoval(r.Context(), s.Store, accounts.Actor{AccountID: ses.AccountID},
		r.PostFormValue("company"), s.Auth.Now()))
}

// closeCompany closes a company whose removal is announced, from its closing date on, its name typed (v1.3,
// requirement 26c).
func (s *Server) closeCompany(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.afterAdmin(w, r, ses, accounts.CloseCompany(r.Context(), s.Store, accounts.Actor{AccountID: ses.AccountID},
		r.PostFormValue("company"), r.PostFormValue("name"), s.Auth.Now()))
}

// reopenCompany opens a closed company again, before it is deleted.
func (s *Server) reopenCompany(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.afterAdmin(w, r, ses, accounts.ReopenCompany(r.Context(), s.Store, accounts.Actor{AccountID: ses.AccountID},
		r.PostFormValue("company"), s.Auth.Now()))
}

func (s *Server) invite(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	email := r.PostFormValue("email")
	_, tok, err := accounts.Invite(r.Context(), s.Store, accounts.Actor{AccountID: ses.AccountID}, email,
		strings.TrimSpace(r.PostFormValue("name")), s.Auth.Now())
	if err != nil {
		s.afterAdmin(w, r, ses, err)
		return
	}
	s.showLink(w, r, ses, auth.NormalizeEmail(email), tok)
}

// showLink shows a setup link once, in this response; only the token's hash is kept. A lost one is replaced
// with "New link".
func (s *Server) showLink(w http.ResponseWriter, r *http.Request, ses auth.Session, email, tok string) {
	base := s.PublicURL
	if base == "" {
		base = "https://" + r.Host
	}
	s.adminPage(w, r, ses, http.StatusOK, Page{Data: AdminPage{Link: base + "/setup/" + tok, LinkFor: email}})
}

func (s *Server) newLink(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	email, tok, err := accounts.NewLink(r.Context(), s.Store, accounts.Actor{AccountID: ses.AccountID},
		r.PostFormValue("account"), s.Auth.Now())
	if err != nil {
		s.afterAdmin(w, r, ses, err)
		return
	}
	s.showLink(w, r, ses, email, tok)
}

// removePasskeyOnly is POST /admin/account/remove: an employee's account of a passkey alone removed by the owner.
func (s *Server) removePasskeyOnly(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	err := accounts.RemovePasskeyOnly(r.Context(), s.Store, accounts.Actor{AccountID: ses.AccountID}, r.PostFormValue("account"), r.PostFormValue("email"))
	s.afterAdmin(w, r, ses, err)
}

func (s *Server) member(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	err := accounts.AddMember(r.Context(), s.Store, accounts.Actor{AccountID: ses.AccountID},
		r.PostFormValue("company"), r.PostFormValue("account"), r.PostFormValue("role"))
	s.afterAdmin(w, r, ses, err)
}

func (s *Server) unlock(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	err := accounts.Unlock(r.Context(), s.Store, accounts.Actor{AccountID: ses.AccountID}, r.PostFormValue("email"))
	s.afterAdmin(w, r, ses, err)
}

// --- passkeys

var errNoPublicURL = errors.New("web: passkeys need WMANAGER_PUBLIC_URL")

// rp is the relying party of passkeys: from the panel's configured address only. Without one, there are no
// passkeys: a request's Host header must never choose the relying party.
func (s *Server) rp() (auth.RP, error) {
	if s.PublicURL == "" {
		return auth.RP{}, errNoPublicURL
	}
	return auth.RPFor(s.PublicURL)
}

func jsonOut(w http.ResponseWriter, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(body)
}

// jsonFail answers a passkey request that didn't work, with no detail for the page (its text is the page's own).
func (s *Server) jsonFail(w http.ResponseWriter, r *http.Request, err error) {
	status, code := http.StatusBadRequest, "failed"
	var tooBig *http.MaxBytesError
	switch {
	case errors.As(err, &tooBig):
		status = http.StatusRequestEntityTooLarge
	case errors.Is(err, errNoPublicURL):
		status, code = http.StatusNotFound, "unavailable"
	case errors.Is(err, auth.ErrStale):
		status, code = http.StatusForbidden, "stale"
	case errors.Is(err, auth.ErrLocked):
		status = http.StatusForbidden
	case errors.Is(err, auth.ErrTooMany):
		status = http.StatusTooManyRequests
	case errors.Is(err, auth.ErrNoSession), errors.Is(err, auth.ErrWrongStage):
		status, code = http.StatusUnauthorized, "signin"
	case errors.Is(err, auth.ErrPasskey), errors.Is(err, auth.ErrNoCeremony), errors.Is(err, auth.ErrNoPasskeys),
		errors.Is(err, auth.ErrBadName), errors.Is(err, auth.ErrCode):
	default:
		s.Log.Error("passkey", "path", r.URL.Path, "err", err)
		status = http.StatusInternalServerError
	}
	jsonOut(w, status, []byte(`{"error":"`+code+`"}`))
}

func readJSON(r *http.Request) ([]byte, error) {
	var b bytes.Buffer
	_, err := b.ReadFrom(r.Body)
	return b.Bytes(), err
}

func (s *Server) passkeySignInBegin(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	rp, err := s.rp()
	if err == nil {
		var opts []byte
		if opts, err = s.Auth.BeginPasskeySignIn(r.Context(), rp, token(r)); err == nil {
			jsonOut(w, http.StatusOK, opts)
			return
		}
	}
	s.jsonFail(w, r, err)
}

func (s *Server) passkeySignInFinish(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	body, err := readJSON(r)
	rp, err2 := s.rp()
	if err == nil {
		err = err2
	}
	var full string
	if err == nil {
		full, err = s.Auth.FinishPasskeySignIn(r.Context(), rp, s.clientAddr(r), token(r), body)
	}
	if err != nil {
		s.jsonFail(w, r, err)
		return
	}
	s.setCookie(w, full, auth.SessionMax)
	jsonOut(w, http.StatusOK, []byte(`{"redirect":"/"}`))
}

// AccountPage is the data of the account's page.
type AccountPage struct {
	Passkeys    []auth.Passkey
	CanAdd      bool   // the panel knows its own address (WMANAGER_PUBLIC_URL), which passkeys need
	SignCode    string // a code for wmanager-sign, shown once
	SignExpires time.Time
	SignStale   bool   // a code needs the second factor given within auth.FreshFor
	LinkVia     string // the SSO connection (its name) the account may be linked to (v1.3, requirement 20a)
	LinkError   string // why a link was refused (a message's key)
	KeyError    string // why a passkey wasn't removed (a message's key)
}

func (s *Server) account(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.accountPage(w, r, ses, AccountPage{})
}

// accountPage shows the account's page, with the status given (200 if none).
func (s *Server) accountPage(w http.ResponseWriter, r *http.Request, ses auth.Session, data AccountPage, status ...int) {
	keys, err := s.Auth.Passkeys(r.Context(), token(r))
	if err != nil {
		s.internal(w, r, err)
		return
	}
	_, rpErr := s.rp()
	data.Passkeys, data.CanAdd = keys, rpErr == nil
	if _, data.LinkVia, err = sso.Linkable(r.Context(), s.Store, ses.AccountID); err != nil {
		s.internal(w, r, err)
		return
	}
	code := http.StatusOK
	if len(status) > 0 {
		code = status[0]
	}
	s.render(w, r, code, "account", &ses, Page{Data: data})
}

// signCode shows a code for wmanager-sign once, in this response.
func (s *Server) signCode(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	code, expires, err := s.Auth.CreateSignCode(r.Context(), token(r))
	if errors.Is(err, auth.ErrStale) {
		s.accountPage(w, r, ses, AccountPage{SignStale: true})
		return
	}
	if errors.Is(err, auth.ErrPasskeyOnly) { // an employee's account of a passkey alone signs nothing (v1.5, part 44d-2)
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
		return
	}
	if err != nil {
		s.internal(w, r, err)
		return
	}
	s.accountPage(w, r, ses, AccountPage{SignCode: code, SignExpires: expires})
}

func (s *Server) signRevoke(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	if err := s.Auth.RevokeSignTokens(r.Context(), token(r)); err != nil {
		s.internal(w, r, err)
		return
	}
	http.Redirect(w, r, "/account", http.StatusSeeOther)
}

func (s *Server) passkeyAddBegin(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	rp, err := s.rp()
	if err == nil {
		var opts []byte
		if opts, err = s.Auth.BeginPasskeyRegistration(r.Context(), rp, token(r)); err == nil {
			jsonOut(w, http.StatusOK, opts)
			return
		}
	}
	s.jsonFail(w, r, err)
}

func (s *Server) passkeyAddFinish(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	body, err := readJSON(r)
	rp, err2 := s.rp()
	if err == nil {
		err = err2
	}
	if err == nil {
		err = s.Auth.FinishPasskeyRegistration(r.Context(), rp, token(r), r.URL.Query().Get("name"), body)
	}
	if err != nil {
		s.jsonFail(w, r, err)
		return
	}
	jsonOut(w, http.StatusOK, []byte(`{"redirect":"/account"}`))
}

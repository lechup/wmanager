package web

import (
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/computers"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The actions approved in advance started from the panel (stage 5b): for an administrator, or a person with the right
// "actions" (the computers of their units), each action of the newest state with the computers it is for and its
// parameters' bounds, started with one click, without a key; the company's newest runs of them, for its members (a
// person: on the computers of their units with the right "data").

// ActionRunsPage is the actions to start and the newest runs.
type ActionRunsPage struct {
	Company  accounts.Company
	IsAdmin  bool
	CanStart bool // an administrator, or a person with the right "actions" for some computer
	Actions  []ActionStart
	Runs     []ActionRunRow
	Started  string // a run just started: its id
	Error    string
	Refresh  bool
	Next     int  // the reload's count, for the next
	Stopped  bool // reloaded MaxReloads times: no more
}

// ActionStart is an action of the newest state, with the computers it is for.
type ActionStart struct {
	verify.Action
	Computers []verify.Computer
}

// ActionRunRow is a run with its computer's name and its parameters as shown, and the size of the file it left (an
// administrator's page only: "" without one).
type ActionRunRow struct {
	statements.ActionRun
	Name, Params, Took, Exit, File string
}

func (s *Server) actionRunsPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	started := r.URL.Query().Get("started")
	if len(started) != 32 || strings.Trim(started, "0123456789abcdef") != "" {
		started = ""
	}
	s.showActionRuns(w, r, ses, ActionRunsPage{Started: started, Error: r.URL.Query().Get("error")})
}

func (s *Server) showActionRuns(w http.ResponseWriter, r *http.Request, ses auth.Session, p ActionRunsPage) {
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
	if !slices.Contains([]string{"", "actionruns.notforthem", "actionruns.lost", "actionruns.badparams", "actionruns.toooften", "actionruns.noaction"}, p.Error) {
		p.Error = ""
	}
	sc, err := statements.ScopeOf(r.Context(), s.Store, ses.AccountID, c.ID)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if p.CanStart = sc.Any(statements.RightActions); p.CanStart {
		if st, err := s.newestState(r, ses, c.ID); err != nil {
			s.internal(w, r, err)
			return
		} else if st != nil {
			for _, a := range st.Actions {
				if a.Name == verify.WakeAction { // (a computer's page wakes it: its sender the server's to pick)
					continue
				}
				as := ActionStart{Action: a}
				for _, pc := range st.Computers {
					if a.MayRun(st.ViewOf(pc.ID).Groups) && sc.May(statements.RightActions, pc.ID) {
						as.Computers = append(as.Computers, pc)
					}
				}
				slices.SortFunc(as.Computers, func(x, y verify.Computer) int { return strings.Compare(x.Name, y.Name) })
				p.Actions = append(p.Actions, as)
			}
		}
	}
	runs, err := statements.ActionRunsOf(r.Context(), s.Store, ses.AccountID, c.ID, "", s.Auth.Now())
	if err != nil {
		s.internal(w, r, err)
		return
	}
	files := map[[2]string]statements.ActionFileInfo{}
	if p.IsAdmin {
		if files, err = statements.ActionFilesOf(r.Context(), s.Store, ses.AccountID, c.ID, s.Auth.Now()); err != nil {
			s.internal(w, r, err)
			return
		}
	}
	names := map[string]string{}
	if list, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID); err == nil {
		for _, pc := range list {
			names[pc.ID] = pc.Name
		}
	}
	for _, ru := range runs {
		if !sc.May(statements.RightData, ru.Computer) { // a person: the runs on their units' computers
			continue
		}
		row := ActionRunRow{ActionRun: ru, Name: names[ru.Computer]}
		if f, ok := files[[2]string{ru.ID, ru.Computer}]; ok {
			row.File = strconv.FormatFloat(float64(f.Size)/(1<<20), 'f', 1, 64) + " MB"
		}
		var ps []string
		for _, k := range slices.Sorted(func(yield func(string) bool) {
			for k := range ru.Params {
				if !yield(k) {
					return
				}
			}
		}) {
			v := ru.Params[k]
			if n := names[v]; k == verify.ParamComputer && ru.Action == verify.WakeAction && n != "" { // (the computer to wake)
				v = n
			}
			ps = append(ps, k+"="+v)
		}
		row.Params = strings.Join(ps, " ")
		if ru.TookMs != nil && ru.EndedAt != nil {
			row.Took = strconv.FormatFloat(float64(*ru.TookMs)/1000, 'f', 1, 64) + " s"
		}
		if ru.ExitCode != nil {
			row.Exit = strconv.Itoa(*ru.ExitCode)
		}
		// The run just started reloads the page while it may change: not past its wait and the longest time limit
		// (a computer gone silent leaves its run running), MaxReloads times at most
		if (ru.Status == "waiting" || ru.Status == "running") && ru.ID == p.Started &&
			s.Auth.Now().Before(ru.RequestedAt.Add(statements.ActionWait+24*time.Hour)) {
			p.Refresh = true
		}
		p.Runs = append(p.Runs, row)
	}
	reloads, _ := strconv.Atoi(r.URL.Query().Get("r"))
	if p.Refresh && reloads >= MaxReloads {
		p.Refresh, p.Stopped = false, true
	}
	p.Next = reloads + 1
	s.render(w, r, http.StatusOK, "actions", &ses, Page{Data: p})
}

// actionFile downloads the file a run left (the diagnostics bundle), for one of the company's administrators; the
// audit log names the download.
func (s *Server) actionFile(w http.ResponseWriter, r *http.Request, ses auth.Session) {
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
	id, computer := r.PathValue("id"), r.PathValue("computer")
	name := computer
	if len(name) > 8 {
		name = name[:8]
	}
	if list, err := computers.List(r.Context(), s.Store, ses.AccountID, c.ID); err == nil {
		for _, pc := range list {
			if pc.ID == computer {
				name = pc.Name
			}
		}
	}
	// A name for the file: the computer's, its letters and digits only
	clean := strings.Map(func(r rune) rune {
		if r < 128 && (r == '-' || r >= '0' && r <= '9' || r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z') {
			return r
		}
		return '_'
	}, name)
	began := false
	err = statements.WriteActionFile(r.Context(), s.Store, ses.AccountID, c.ID, id, computer, s.Auth.Now(), func(size int64) {
		began = true
		w.Header().Set("Content-Type", "application/zip")
		w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
		w.Header().Set("Content-Disposition", `attachment; filename="wmanager-`+clean+"-"+id[:8]+`.zip"`)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
	}, newPacedWriter(w)) // up to agentproto.MaxActionFile: for as long as the browser takes (transfer.go)
	switch {
	case began: // written, or cut short: nothing more to say
	case errors.Is(err, statements.ErrNoActionFile):
		s.fail(w, r, http.StatusNotFound, "error.notfound")
	case errors.Is(err, statements.ErrNotAdmin), errors.Is(err, statements.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case err != nil:
		s.internal(w, r, err)
	}
}

// startAction starts an action of the newest state on the computers chosen, with the parameters given (the server's
// checks spare the computers a request they would refuse; they check it all again).
func (s *Server) startAction(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok, err := s.companyOf(r, ses)
	if err != nil {
		s.internal(w, r, err)
		return
	}
	if !ok {
		s.fail(w, r, http.StatusNotFound, "error.notfound")
		return
	}
	// An administrator, or a person with the right "actions" for these computers: StartAction checks it
	if err := r.ParseForm(); err != nil {
		s.fail(w, r, http.StatusBadRequest, "error.badinput")
		return
	}
	params := map[string]string{}
	for k, v := range r.PostForm {
		if name, ok := strings.CutPrefix(k, "param_"); ok && len(v) == 1 {
			params[name] = strings.TrimSpace(v[0])
		}
	}
	back := "/c/" + c.ID + "/actions"
	id, err := statements.StartAction(r.Context(), s.Store, ses.AccountID, c.ID, r.PostFormValue("action"), r.PostForm["computers"],
		params, s.Auth.Now())
	switch {
	case errors.Is(err, statements.ErrLostComputer):
		http.Redirect(w, r, back+"?error=actionruns.lost", http.StatusSeeOther)
	case errors.Is(err, statements.ErrNotForThem):
		http.Redirect(w, r, back+"?error=actionruns.notforthem", http.StatusSeeOther)
	case errors.Is(err, statements.ErrActionParam):
		http.Redirect(w, r, back+"?error=actionruns.badparams", http.StatusSeeOther)
	case errors.Is(err, statements.ErrTooOften):
		http.Redirect(w, r, back+"?error=actionruns.toooften", http.StatusSeeOther)
	case errors.Is(err, statements.ErrNoStateAction):
		http.Redirect(w, r, back+"?error=actionruns.noaction", http.StatusSeeOther)
	case errors.Is(err, statements.ErrNotAdmin), errors.Is(err, statements.ErrNotMember):
		s.fail(w, r, http.StatusForbidden, "error.forbidden")
	case err != nil:
		s.internal(w, r, err)
	default:
		s.Hub.Notify(c.ID) // the computers' polls: at once
		http.Redirect(w, r, back+"?started="+id, http.StatusSeeOther)
	}
}

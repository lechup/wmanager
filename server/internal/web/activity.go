package web

import (
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/lechup/wmanager/server/internal/accounts"
	"github.com/lechup/wmanager/server/internal/auth"
	"github.com/lechup/wmanager/server/internal/statements"
	"github.com/lechup/wmanager/verify"
)

// The statistics of the computers' use in the next state (v1.5, requirement 44, part 44e-2; docs/v1.5.md "The
// notice and the start date"): on or off, the start, the notice in the company's languages, the groups left out.
// The member is offered once every computer of the company takes it (verify.ActivityLevel); its announced day is
// wmanager-sign's to set when the state is signed.

// ActivityPage is the next state's statistics member, for an administrator.
type ActivityPage struct {
	Company   accounts.Company
	Next      statements.Next
	Activity  verify.Activity                  // the draft's (off, empty, when it has none), or as typed
	Notices   map[string]verify.ActivityNotice // by language, the draft's or as typed
	Languages []string
	Names     map[string]string // each language's own name
	Groups    []string          // the draft's groups, to leave out
	Earliest  string            // the earliest start the panel takes now
	Flash     *Flash
	Saved     bool
	OldShown  bool // the flash says the computers don't all take it
}

// activityForm is the member as typed: shown again when refused, rather than lost.
type activityForm struct {
	Activity verify.Activity
	Notices  map[string]verify.ActivityNotice
}

// languageNames are the notice's languages by their own names.
var languageNames = map[string]string{"en": "English", "pl": "Polski", "de": "Deutsch", "fr": "Français", "es": "Español",
	"it": "Italiano", "nl": "Nederlands", "pt": "Português", "ro": "Română", "cs": "Čeština"}

// activityEarliest is the earliest start the panel takes: 14 days after the newest state's announced day while
// gathering stays on there, else 14 days from today (the server's date; wmanager-sign checks it again against its
// own, when the state is signed).
func activityEarliest(n statements.Next, now time.Time) time.Time {
	if a := n.Activity; a != nil && a.On {
		if announced, ok := verify.ParseDay(a.Announced); ok {
			return announced.AddDate(0, 0, verify.ActivityNoticeDays)
		}
	}
	today, _ := verify.ParseDay(now.Local().Format(verify.DayLayout))
	return today.AddDate(0, 0, verify.ActivityNoticeDays)
}

func (s *Server) activityPage(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	s.showActivity(w, r, ses, nil, nil)
}

func (s *Server) showActivity(w http.ResponseWriter, r *http.Request, ses auth.Session, f *Flash, typed *activityForm) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	p := ActivityPage{Company: c, Next: n, Languages: verify.ActivityLanguages, Names: languageNames, Notices: map[string]verify.ActivityNotice{},
		Earliest: activityEarliest(n, s.Auth.Now()).Format(verify.DayLayout), Flash: f, Saved: r.URL.Query().Get("saved") == "1",
		OldShown: f != nil && f.Key == "activity.old"}
	switch a := n.Draft.Activity; {
	case typed != nil:
		p.Activity, p.Notices = typed.Activity, typed.Notices
	case a != nil:
		p.Activity = *a
		for _, x := range a.Notice {
			p.Notices[x.Lang] = x
		}
	}
	for _, g := range statements.Groups(n.Draft) {
		p.Groups = append(p.Groups, g.Name)
	}
	s.render(w, r, f.status(), "state_activity", &ses, Page{Data: p})
}

// saveActivity sets the next state's statistics member from the form. On: a start from the earliest the panel takes
// (activityEarliest) and a notice in one language at least, each language's title and text both given or neither.
// Off: the start, the notice and the groups kept for later; while some computer doesn't take the member yet, off
// takes it out, so the state is one every computer takes. What is refused is shown again as typed.
func (s *Server) saveActivity(w http.ResponseWriter, r *http.Request, ses auth.Session) {
	c, ok := s.adminCompany(w, r, ses)
	if !ok {
		return
	}
	n, ok := s.nextOf(w, r, ses, c)
	if !ok {
		return
	}
	on := r.PostFormValue("on") == "1"
	a := verify.Activity{On: on, Start: strings.TrimSpace(r.PostFormValue("start")), Notice: []verify.ActivityNotice{},
		LeftOut: []string{}}
	typed := &activityForm{Notices: map[string]verify.ActivityNotice{}}
	show := func(f *Flash) { s.showActivity(w, r, ses, f, typed) }
	var refused *Flash
	for _, l := range verify.ActivityLanguages {
		title := strings.TrimSpace(r.PostFormValue("title_" + l))
		text := noticeText(r.PostFormValue("text_" + l))
		typed.Notices[l] = verify.ActivityNotice{Lang: l, Title: title, Text: text}
		switch {
		case title == "" && text == "":
		case title == "" || text == "":
			if refused == nil {
				refused = &Flash{Key: "activity.half", Args: []any{languageNames[l]}, Status: http.StatusBadRequest}
			}
		default:
			a.Notice = append(a.Notice, verify.ActivityNotice{Lang: l, Title: title, Text: text})
		}
	}
	// A group left out is one of the draft's, by its name there (as it is renamed, regardless of case); those the
	// draft leaves out already keep their order, so the member saved as it is is the draft's
	groups := statements.Groups(n.Draft)
	var chosen []string
	for _, g := range r.PostForm["left_out"] {
		i := slices.IndexFunc(groups, func(x statements.Group) bool { return strings.EqualFold(x.Name, g) })
		if i < 0 {
			if refused == nil {
				refused = &Flash{Key: "editor.nogroup", Status: http.StatusBadRequest}
			}
			continue
		}
		chosen = append(chosen, groups[i].Name)
	}
	var before []string
	if n.Draft.Activity != nil {
		before = n.Draft.Activity.LeftOut
	}
	for _, g := range slices.Concat(before, chosen) {
		if slices.ContainsFunc(chosen, func(x string) bool { return strings.EqualFold(x, g) }) &&
			!slices.ContainsFunc(a.LeftOut, func(x string) bool { return strings.EqualFold(x, g) }) {
			a.LeftOut = append(a.LeftOut, g)
		}
	}
	typed.Activity = a
	if a.Start != "" {
		if _, ok := verify.ParseDay(a.Start); !ok && refused == nil {
			refused = &Flash{Key: "activity.badstart", Status: http.StatusBadRequest}
		}
	}
	if refused != nil {
		show(refused)
		return
	}
	var next *verify.Activity
	switch {
	case on && n.OldActivity > 0:
		show(&Flash{Key: "activity.old", Args: []any{n.OldActivity, n.Computers}, Status: http.StatusConflict})
		return
	case on && len(a.Notice) == 0:
		show(&Flash{Key: "activity.nonotice", Status: http.StatusBadRequest})
		return
	case on:
		earliest := activityEarliest(n, s.Auth.Now())
		if start, _ := verify.ParseDay(a.Start); a.Start == "" || start.Before(earliest) {
			show(&Flash{Key: "activity.early", Args: []any{earliest.Format(verify.DayLayout)}, Status: http.StatusBadRequest})
			return
		}
		// While gathering stays on, the newest state's announced day (wmanager-sign keeps it): a draft saved as it is
		// is the newest's; turned on anew, none (wmanager-sign's day)
		if n.Activity != nil && n.Activity.On {
			a.Announced = n.Activity.Announced
		}
		next = &a
	case n.OldActivity > 0: // off, with a computer that doesn't take the member: none, as such a computer takes
	default:
		next = &a
	}
	s.editNext(w, r, ses, "/state/activity?saved=1", show, func(d *verify.StateDraft) error {
		d.Activity = next
		return nil
	})
}

// noticeText is a notice's text as typed: its lines split by "\n" only (a browser sends "\r\n"), each without the
// spaces after it, and no empty line before or after.
func noticeText(s string) string {
	lines := strings.Split(strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n"), "\n")
	for i, l := range lines {
		lines[i] = strings.TrimRight(l, " \t")
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

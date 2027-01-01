package agent

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/lechup/wmanager/verify"
)

// The statistics' notice on the computer (v1.5, part 44e-3; docs/v1.5.md, "The notice and the start date"): while
// the held state has this computer gather (State.Gathers), its notice is Windows' legal notice at the sign-in, and
// the computer gathers from the start date, but never before 14 days after an employee first signed in past that
// notice (decided 2027-01-01: each computer counts its own 14 days, one enrolled later too). A new announced day is
// a new notice: its 14 days are counted again. A computer in a group left out shows nothing (decided 2027-01-01).
// Where the sign-in screen can't show it, the company holding a legal notice of its own there or Windows signing in
// by itself (which the legal notice would hold, trial 53), the helper shows it in each session (part 44e-3b): until
// then such a computer doesn't gather.

// ActivityNoticeFile is what the agent keeps of the notice.
const ActivityNoticeFile = "activity-notice.json"

// LegalNotice is Windows' legal notice at the sign-in (LegalNoticeCaption and LegalNoticeText), and whether Windows
// signs in by itself.
type LegalNotice interface {
	Read() (caption, text string, err error)
	Write(caption, text string) error // both empty: none
	AutoSignIn() (bool, error)
}

// noticeKept is ActivityNoticeFile: the announced day whose notice is set, when it was set at the sign-in screen, the
// first employee's sign-in after that (the notice shown), and the legal notice as the agent wrote it ("" none).
type noticeKept struct {
	Announced string    `json:"announced"`
	Set       time.Time `json:"set,omitzero"`
	Shown     time.Time `json:"shown,omitzero"`
	Caption   string    `json:"caption,omitempty"`
	Text      string    `json:"text,omitempty"`
	// Helper: the sign-in screen can't show it (the company's own legal notice there, or an automatic sign-in)
	Helper bool `json:"helper,omitempty"`
}

// activityHere is the held state's statistics member and whether it has this computer gather (on, none of its groups
// left out).
func (a *Agent) activityHere() (verify.Activity, bool) {
	v := a.view.Load()
	if v == nil || v.state == nil || !v.state.ActivityOn() {
		return verify.Activity{}, false
	}
	return *v.state.Activity, v.state.Gathers(v.state.ViewOf(a.Identity.Computer))
}

// Gathering says whether the computer gathers the statistics at now: the held state has it gather, from its start
// date (00:00 on the computer's clock), and 14 days have passed since an employee first signed in past its notice.
func (a *Agent) Gathering(now time.Time) bool {
	act, gathers := a.activityHere()
	k := a.noticeNow.Load()
	if !gathers || k == nil || k.Announced != act.Announced || k.Shown.IsZero() {
		return false
	}
	day, ok := verify.ParseDay(act.Start)
	if !ok {
		return false
	}
	start := time.Date(day.Year(), day.Month(), day.Day(), 0, 0, 0, 0, time.Local)
	return !now.Before(start) && !now.Before(k.Shown.AddDate(0, 0, verify.ActivityNoticeDays))
}

// noticeOf is the legal notice of the state's notices: one language's title and text; more, their titles together
// and each one's text under its title, one after another.
func noticeOf(ns []verify.ActivityNotice) (caption, text string) {
	crlf := func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") }
	if len(ns) == 1 {
		return ns[0].Title, crlf(ns[0].Text)
	}
	var titles, texts []string
	for _, n := range ns {
		titles = append(titles, n.Title)
		texts = append(texts, n.Title+"\r\n"+crlf(n.Text))
	}
	return strings.Join(titles, " / "), strings.Join(texts, "\r\n\r\n")
}

// syncNotice sets the legal notice as the held state says, notes when an employee first signed in past it, and tells
// OnGathering when gathering turns on or off. What it can't read or write is tried again at the next round.
func (a *Agent) syncNotice() {
	if a.Legal == nil {
		return
	}
	now := a.now()
	defer func() {
		if on := a.Gathering(now); on != a.gatheringWas {
			a.gatheringWas = on
			a.Log.Info("the statistics' gathering", "on", on)
			if a.OnGathering != nil {
				a.OnGathering()
			}
		}
	}()
	if !a.noticeLoaded {
		var k noticeKept
		switch err := read(a.Dir, ActivityNoticeFile, &k); {
		case err == nil:
			a.noticeNow.Store(&k)
		case !errors.Is(err, os.ErrNotExist):
			a.Log.Warn("the statistics' notice kept can't be read: shown again", "err", err)
		}
		a.noticeLoaded = true
	}
	kept := a.noticeNow.Load()
	act, gathers := a.activityHere()
	caption, text, err := a.Legal.Read()
	if err != nil {
		a.Log.Warn("the sign-in's legal notice can't be read", "err", err)
		return
	}
	if !gathers {
		if kept == nil {
			return
		}
		if kept.Caption != "" && caption == kept.Caption && text == kept.Text { // the agent's, as it wrote it
			if err := a.Legal.Write("", ""); err != nil {
				a.Log.Warn("the statistics' notice can't be taken off the sign-in", "err", err)
				return
			}
		}
		if err := os.Remove(filepath.Join(a.Dir, ActivityNoticeFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			a.Log.Warn("the statistics' notice kept can't be removed", "err", err)
			return
		}
		a.noticeNow.Store(nil)
		a.Log.Info("the statistics' notice taken off")
		return
	}
	next := noticeKept{Announced: act.Announced}
	if kept != nil {
		next = *kept
		if kept.Announced != act.Announced { // a new notice: shown again, its days counted again
			next = noticeKept{Announced: act.Announced, Caption: kept.Caption, Text: kept.Text}
		}
	}
	auto, err := a.Legal.AutoSignIn()
	if err != nil {
		a.Log.Warn("whether Windows signs in by itself can't be read", "err", err)
		return
	}
	wantCaption, wantText := noticeOf(act.Notice)
	written := next.Caption != "" && caption == next.Caption && text == next.Text
	ours := written || caption == "" && text == "" || caption == wantCaption && text == wantText
	switch {
	case auto || !ours: // the helper's to show (part 44e-3b)
		if auto && written {
			if err := a.Legal.Write("", ""); err != nil { // it would hold the automatic sign-in
				a.Log.Warn("the statistics' notice can't be taken off the sign-in", "err", err)
				return
			}
		}
		next.Caption, next.Text, next.Helper = "", "", true
	default:
		if caption != wantCaption || text != wantText {
			if err := a.Legal.Write(wantCaption, wantText); err != nil {
				a.Log.Warn("the statistics' notice can't be set at the sign-in", "err", err)
				return
			}
			a.Log.Info("the statistics' notice set at the sign-in", "announced", act.Announced)
		}
		next.Caption, next.Text, next.Helper = wantCaption, wantText, false
		if next.Set.IsZero() {
			next.Set = now
		}
	}
	if !next.Set.IsZero() && next.Shown.IsZero() && a.SignIns != nil {
		ins, err := a.SignIns()
		if err != nil {
			a.Log.Warn("the sessions' sign-ins can't be read", "err", err)
		}
		for _, t := range ins {
			if t.After(next.Set) && (next.Shown.IsZero() || t.Before(next.Shown)) {
				next.Shown = t
			}
		}
		if !next.Shown.IsZero() {
			a.Log.Info("the statistics' notice shown at an employee's sign-in", "at", next.Shown,
				"gathering from", max(next.Shown.AddDate(0, 0, verify.ActivityNoticeDays).Format(verify.DayLayout), act.Start))
		}
	}
	if kept != nil && next == *kept {
		return
	}
	if err := write(a.Dir, ActivityNoticeFile, next); err != nil {
		a.Log.Warn("the statistics' notice can't be kept", "err", err)
		return
	}
	a.noticeNow.Store(&next)
}

// NoticeWritten is the legal notice the agent wrote for the statistics, as its folder dir keeps it (ok: one written),
// for the uninstall to take it off.
func NoticeWritten(dir string) (caption, text string, ok bool, err error) {
	var k noticeKept
	if err := read(dir, ActivityNoticeFile, &k); errors.Is(err, os.ErrNotExist) {
		return "", "", false, nil
	} else if err != nil {
		return "", "", false, err
	}
	return k.Caption, k.Text, k.Caption != "", nil
}

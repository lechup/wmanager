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
// Where the sign-in screen can't show it (the company holding a legal notice of its own there or in Winlogon's older
// place, or Windows signing in by itself, which the legal notice would hold: trials 53 and 71), the service shows it
// in a window of its own in each employee's session until one first presses its OK (part 44e-3b, NoticeToShow and
// NoticeOK; decided 2027-01-01), the OK its showing.

// ActivityNoticeFile is what the agent keeps of the notice.
const ActivityNoticeFile = "activity-notice.json"

// LegalNotice is Windows' legal notice at the sign-in (LegalNoticeCaption and LegalNoticeText), and Held: whether the
// sign-in can't show the agent's though its place is free (Windows signing in by itself, which the notice would hold;
// a company's notice in an older place, which the agent's would hide).
type LegalNotice interface {
	Read() (caption, text string, err error)
	Write(caption, text string) error // both empty: none
	Held() (bool, error)
}

// noticeKept is ActivityNoticeFile: the announced day whose notice is set, when it was set at the sign-in screen, the
// first employee's sign-in after that (the notice shown), and the legal notice as the agent wrote it ("" none).
type noticeKept struct {
	Announced string    `json:"announced"`
	Set       time.Time `json:"set,omitzero"`
	Shown     time.Time `json:"shown,omitzero"`
	Caption   string    `json:"caption,omitempty"`
	Text      string    `json:"text,omitempty"`
	// WasCaption and WasText: what of the agent's the sign-in held when it wrote another, until that one is in place
	// (a write that failed leaves it there, still the agent's)
	WasCaption string `json:"was_caption,omitempty"`
	WasText    string `json:"was_text,omitempty"`
	// Helper: the sign-in screen can't show it (the company's own legal notice there, or an automatic sign-in)
	Helper bool `json:"helper,omitempty"`
	// Floor: the latest setting made void before it was shown; one set again is never before it (nor before the
	// setting it renews), so a clock set back since doesn't move it back
	Floor time.Time `json:"floor,omitzero"`
}

// later is the latest of ts.
func later(ts ...time.Time) time.Time {
	var l time.Time
	for _, t := range ts {
		if t.After(l) {
			l = t
		}
	}
	return l
}

// written are the legal notices the agent wrote, as kept.
func (k *noticeKept) written() [][2]string {
	return [][2]string{{k.Caption, k.Text}, {k.WasCaption, k.WasText}}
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
// date (00:00 on the computer's clock), and 14 days have passed since its notice was first shown: an employee signed
// in past it, or pressed the OK of the helper's (NoticeOK). Shown once, it gathers whatever the sign-in shows since
// (decided 2027-01-01: the helper's notice only until the first OK).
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

// loadNotice reads the notice kept, once since the agent started (at its load, so the gathering, which starts before
// the agent's loop, knows it at once).
func (a *Agent) loadNotice() {
	if a.noticeLoaded {
		return
	}
	a.noticeLoaded = true
	var k noticeKept
	switch err := read(a.Dir, ActivityNoticeFile, &k); {
	case err == nil:
		a.noticeNow.Store(&k)
		a.gatheringWas = a.Gathering(a.now())
		_, _, _, a.helperNoticeWas = a.NoticeToShow()
	case !errors.Is(err, os.ErrNotExist): // told once the agent's log is there (its loop's first round)
		a.noticeNote = err.Error()
	}
}

// keepNotice keeps the notice as k (nil: none).
func (a *Agent) keepNotice(k *noticeKept) error {
	if k == nil {
		if err := os.Remove(filepath.Join(a.Dir, ActivityNoticeFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if err := write(a.Dir, ActivityNoticeFile, *k); err != nil {
		return err
	} else {
		c := *k // a copy: the caller's goes on changing, the gathering reading this one
		k = &c
	}
	a.noticeNow.Store(k)
	return nil
}

// theAgents says whether a legal notice is the agent's (some of it set): each of its title and text empty or one the
// agent wrote or writes (a write cut between the two, the agent's too).
func theAgents(caption, text string, mine ...[2]string) bool {
	if caption == "" && text == "" {
		return false
	}
	is := func(v string, i int) bool {
		if v == "" {
			return true
		}
		for _, m := range mine {
			if m[i] != "" && v == m[i] {
				return true
			}
		}
		return false
	}
	return is(caption, 0) && is(text, 1)
}

// NoticeToShow is the notice the window shows in the employees' sessions (part 44e-3b), with its announced day: while
// the held state has the computer gather, the sign-in can't show it (the company's own legal notice there, or an
// automatic sign-in), and nobody pressed its OK yet (decided 2027-01-01); ok false otherwise, and while the clock is
// behind the setting it follows (an OK not counted then: shown once the clock is past it).
func (a *Agent) NoticeToShow() (announced, caption, text string, ok bool) {
	act, gathers := a.activityHere()
	k := a.noticeNow.Load()
	if !gathers || k == nil || k.Announced != act.Announced || !k.Helper || !k.Shown.IsZero() ||
		a.now().Before(later(k.Floor, k.Set)) {
		return "", "", "", false
	}
	caption, text = noticeOf(act.Notice)
	return act.Announced, caption, text, true
}

// NoticeOK notes that an employee pressed the OK of the window's notice, as NoticeToShow gave it: shown then, its 14
// days counted from it. False when it isn't counted: not the notice to show now (another announced day, another text,
// none), or the clock behind the setting it follows (the OK is asked for again).
func (a *Agent) NoticeOK(announced, caption, text string) bool {
	a.noticeMu.Lock()
	defer a.noticeMu.Unlock()
	kept := a.noticeNow.Load()
	act, gathers := a.activityHere()
	if !gathers || kept == nil || kept.Announced != announced || act.Announced != announced || !kept.Helper ||
		!kept.Shown.IsZero() {
		return false
	}
	if c, t := noticeOf(act.Notice); c != caption || t != text {
		return false // a window of the text before: the new one shown instead
	}
	now := a.now()
	if floor := later(kept.Floor, kept.Set); now.Before(floor) {
		a.Log.Warn("the statistics' notice: an OK with the clock behind its setting, not counted", "set", floor)
		return false
	}
	next := *kept
	next.Shown = now
	if err := a.keepNotice(&next); err != nil {
		a.Log.Warn("the statistics' notice can't be kept", "err", err)
		return false
	}
	a.Log.Info("the statistics' notice shown by the helper: an employee pressed its OK", "at", now,
		"gathering from", max(now.AddDate(0, 0, verify.ActivityNoticeDays).Format(verify.DayLayout), act.Start))
	return true
}

// syncNotice sets the legal notice as the held state says, notes when an employee first signed in past it, and tells
// OnGathering when gathering turns on or off. What it can't read or write is tried again at the next round; what it
// writes at the sign-in it keeps first, so none of the agent's is left there unknown.
func (a *Agent) syncNotice() {
	if a.Legal == nil {
		return
	}
	a.noticeMu.Lock() // NoticeOK's, from the gathering
	defer a.noticeMu.Unlock()
	a.loadNotice()
	if a.noticeNote != "" {
		a.Log.Warn("the statistics' notice kept can't be read: shown again", "err", a.noticeNote)
		a.noticeNote = ""
	}
	defer func() {
		on := a.Gathering(a.now())
		_, _, _, show := a.NoticeToShow()
		if on != a.gatheringWas {
			a.Log.Info("the statistics' gathering", "on", on)
		}
		if on != a.gatheringWas || show != a.helperNoticeWas {
			a.gatheringWas, a.helperNoticeWas = on, show
			if a.OnGathering != nil {
				a.OnGathering()
			}
		}
	}()
	now := a.now()
	kept := a.noticeNow.Load()
	act, gathers := a.activityHere()
	if !gathers {
		if kept == nil {
			return
		}
		// Its days void first (a failure below mustn't leave them for a later turning on), what it wrote kept
		if kept.Announced != "" || !kept.Set.IsZero() {
			void := &noticeKept{Caption: kept.Caption, Text: kept.Text, WasCaption: kept.WasCaption, WasText: kept.WasText}
			if err := a.keepNotice(void); err != nil {
				a.Log.Warn("the statistics' notice kept can't be changed", "err", err)
				return
			}
			kept = void
		}
		caption, text, err := a.Legal.Read()
		if err != nil {
			a.Log.Warn("the sign-in's legal notice can't be read", "err", err)
			return
		}
		if theAgents(caption, text, kept.written()...) {
			if err := a.Legal.Write("", ""); err != nil {
				a.Log.Warn("the statistics' notice can't be taken off the sign-in", "err", err)
				return
			}
		}
		if err := a.keepNotice(nil); err != nil {
			a.Log.Warn("the statistics' notice kept can't be removed", "err", err)
			return
		}
		a.Log.Info("the statistics' notice taken off")
		return
	}
	next := noticeKept{Announced: act.Announced}
	if kept != nil {
		next = *kept
		if kept.Announced != act.Announced { // a new notice: shown again, its days counted again
			next = noticeKept{Announced: act.Announced, Caption: kept.Caption, Text: kept.Text, WasCaption: kept.WasCaption,
				WasText: kept.WasText}
		}
	}
	// Set or shown ahead of the clock (one set back since): never moved back, so a sign-in while the clock is behind
	// isn't one past the notice; it waits for the clock (a new announced day starts it again)
	if ahead := next.Set.After(now.Add(24*time.Hour)) || next.Shown.After(now.Add(24*time.Hour)); ahead != a.noticeAhead {
		a.noticeAhead = ahead
		if ahead {
			a.Log.Warn("the statistics' notice was set or shown ahead of the clock: waiting for it", "set", next.Set,
				"shown", next.Shown)
		}
	}
	caption, text, err := a.Legal.Read()
	if err != nil {
		a.Log.Warn("the sign-in's legal notice can't be read", "err", err)
		return
	}
	held, err := a.Legal.Held()
	if err != nil {
		a.Log.Warn("whether the sign-in can show the notice can't be read", "err", err)
		return
	}
	want := [2]string{}
	want[0], want[1] = noticeOf(act.Notice)
	mine := theAgents(caption, text, append(next.written(), want)...)
	free := caption == "" && text == "" || mine
	switch {
	case held || !free: // the window's to show (NoticeToShow): what the sign-in shows isn't its notice
		if mine {
			if err := a.Legal.Write("", ""); err != nil { // it would hold the automatic sign-in, or hide another's
				a.Log.Warn("the statistics' notice can't be taken off the sign-in", "err", err)
				return
			}
		}
		next.Caption, next.Text, next.Helper = "", "", true
		if next.Shown.IsZero() { // set again once the sign-in shows it, not before this setting
			next.Floor, next.Set = later(next.Floor, next.Set), time.Time{}
		}
	case caption != want[0] || text != want[1]:
		// Kept first as it is to be written, with what of the agent's the sign-in holds now (still its own should the
		// write fail), as the helper's or not as before; then written: the sign-in's new notice counted from its write
		pre := next
		pre.Caption, pre.Text, pre.WasCaption, pre.WasText = want[0], want[1], "", ""
		if mine {
			pre.WasCaption, pre.WasText = caption, text
		}
		if err := a.keepNotice(&pre); err != nil {
			a.Log.Warn("the statistics' notice can't be kept", "err", err)
			return
		}
		if err := a.Legal.Write(want[0], want[1]); err != nil {
			a.Log.Warn("the statistics' notice can't be set at the sign-in", "err", err)
			return
		}
		next = pre
		next.Helper, next.WasCaption, next.WasText = false, "", ""
		if next.Shown.IsZero() {
			next.Set = later(a.now(), next.Set, next.Floor)
		}
		a.Log.Info("the statistics' notice set at the sign-in", "announced", act.Announced)
	default: // in place
		next.Caption, next.Text, next.Helper, next.WasCaption, next.WasText = want[0], want[1], false, "", ""
		if next.Set.IsZero() {
			next.Set = later(now, next.Floor)
		}
	}
	// Shown at the first employee's sign-in after it was set, while the sign-in shows it
	if !next.Set.IsZero() && next.Shown.IsZero() && a.SignIns != nil { // (none set while the helper's)
		ins, err := a.SignIns()
		if err != nil {
			a.Log.Warn("the sessions' sign-ins can't be read", "err", err)
		}
		for _, t := range ins {
			if t.After(next.Set) && !t.After(now.Add(time.Minute)) && (next.Shown.IsZero() || t.Before(next.Shown)) {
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
	if err := a.keepNotice(&next); err != nil {
		a.Log.Warn("the statistics' notice can't be kept", "err", err)
	}
}

// ClearNotice takes the statistics' notice off the sign-in l, as the agent's folder dir keeps it (the agent's
// uninstall): a legal notice that isn't the agent's left as it is.
func ClearNotice(dir string, l LegalNotice) error {
	var k noticeKept
	if err := read(dir, ActivityNoticeFile, &k); errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	caption, text, err := l.Read()
	if err != nil || !theAgents(caption, text, k.written()...) {
		return err
	}
	return l.Write("", "")
}

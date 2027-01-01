package verify

import (
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

// The state's activity member (v1.5, requirement 44, docs/v1.5.md "The notice and the start date"): the company's
// statistics of its computers' use, on or off, with the notice its employees get and a start at least 14 days after
// it was announced. It is the format's level 7 (ActivityLevel): an agent of v1.4 parses a state strictly and refuses
// one with it, so the server gives it only once every computer of the company takes it.

// ActivityLevel is the level a computer must take for a state with Activity.
const ActivityLevel = 7

// Activity is the company's statistics of its computers' use.
type Activity struct {
	// On says the computers gather (from Start, and 14 days after each shows the notice again, agent.md).
	On bool `json:"on"`
	// Announced is the day gathering was turned on (YYYY-MM-DD, wmanager-sign's own clock, its local date): set in
	// the first state that turns it on after one with it off or missing, kept in the states after while it stays on;
	// "" while off. A state held signed by an administrator removed since counts as none: the next one is announced
	// anew (wmanager-sign knows nothing of it as its own).
	Announced string `json:"announced"`
	// Start is the first day gathered (YYYY-MM-DD, each computer's local date): at least ActivityNoticeDays after
	// Announced while on; "" or a day while off (the panel keeps what it had).
	Start string `json:"start"`
	// Notice is the company's notice in its languages, shown one after another at Windows' sign-in and in the
	// employee's page of the panel: one at least while on.
	Notice []ActivityNotice `json:"notice"`
	// LeftOut are the groups whose computers gather nothing: a computer in any of them (its own or default groups)
	// is left out.
	LeftOut []string `json:"left_out"`
}

// ActivityNotice is the notice in one language.
type ActivityNotice struct {
	Lang  string `json:"lang"`  // one of ActivityLanguages
	Title string `json:"title"` // at most MaxNoticeTitle characters, one line
	Text  string `json:"text"`  // at most MaxNoticeText characters, lines split by "\n"
}

// ActivityLanguages are the languages a notice may be in: wmanager's own (docs/i18n.md).
var ActivityLanguages = []string{"en", "pl", "de", "fr", "es", "it", "nl", "pt", "ro", "cs"}

// ActivityNoticeDays is how many days the notice comes before gathering starts: the start at least so many days
// after the announced day (decided 2026-12-24: Polish labour law's two weeks, art. 22² and 22³ of the Labour Code).
const ActivityNoticeDays = 14

// The notice's limits, in characters (the sign-in screen shows them all, one language after another).
const (
	MaxNoticeTitle = 100
	MaxNoticeText  = 4000
	MaxNoticeLines = 100 // a text's lines, blank ones too
)

// DayLayout is how the activity member writes a day.
const DayLayout = "2006-01-02"

// ParseDay reads a day as the activity member writes it, strictly.
func ParseDay(s string) (time.Time, bool) {
	t, err := time.Parse(DayLayout, s)
	return t, err == nil // two digits each, a real day: time.Parse refuses the rest
}

// checkActivity checks the state's activity member (none: nothing to check).
func checkActivity(a *Activity) error {
	if a == nil {
		return nil
	}
	if err := checkNames("state: activity's groups left out", a.LeftOut, 100); err != nil {
		return err
	}
	if len(a.Notice) > len(ActivityLanguages) {
		return bad("state: activity: more than %d notices", len(ActivityLanguages))
	}
	seen := map[string]bool{}
	for _, n := range a.Notice {
		if !slices.Contains(ActivityLanguages, n.Lang) || seen[n.Lang] {
			return bad("state: activity: notice language %q bad or twice", n.Lang)
		}
		seen[n.Lang] = true
		if err := checkNoticeText("title", n.Title, MaxNoticeTitle, false); err != nil {
			return err
		}
		if err := checkNoticeText("text", n.Text, MaxNoticeText, true); err != nil {
			return err
		}
	}
	if a.Start != "" {
		if _, ok := ParseDay(a.Start); !ok {
			return bad("state: activity: start %q not a day", a.Start)
		}
	}
	if !a.On {
		if a.Announced != "" {
			return bad("state: activity: announced while off")
		}
		return nil
	}
	if a.Start == "" || len(a.Notice) == 0 {
		return bad("state: activity: on without a start or a notice")
	}
	announced, ok := ParseDay(a.Announced)
	if !ok {
		return bad("state: activity: announced %q not a day", a.Announced)
	}
	if start, _ := ParseDay(a.Start); start.Before(announced.AddDate(0, 0, ActivityNoticeDays)) {
		return bad("state: activity: start %s less than %d days after it was announced, %s", a.Start,
			ActivityNoticeDays, a.Announced)
	}
	return nil
}

// checkNoticeText checks a notice's title or text: not empty, not spaced around, at most max characters, no
// control, formatting or invisible character but, in a text (lines), "\n" between lines.
func checkNoticeText(what, s string, max int, lines bool) error {
	if s == "" || strings.TrimSpace(s) != s || utf8.RuneCountInString(s) > max || !utf8.ValidString(s) {
		return bad("state: activity: a notice's %s empty, spaced around or longer than %d", what, max)
	}
	if !lines && strings.Contains(s, "\n") {
		return bad("state: activity: a notice's %s of more than one line", what)
	}
	if strings.Count(s, "\n") >= MaxNoticeLines {
		return bad("state: activity: a notice's %s of more than %d lines", what, MaxNoticeLines)
	}
	for _, l := range strings.Split(s, "\n") {
		if !printable(l) || strings.ContainsFunc(l, noticeInvisible) {
			return bad("state: activity: a notice's %s with a control or invisible character", what)
		}
	}
	return nil
}

// noticeInvisible is a character a notice's text has no use for that shows nothing, beyond those no name takes
// (printable): the combining grapheme joiner, Khmer's inherent vowels, the variation selectors.
func noticeInvisible(r rune) bool {
	return r == 0x034F || r == 0x17B4 || r == 0x17B5 || r >= 0xFE00 && r <= 0xFE0F || r >= 0xE0100 && r <= 0xE01EF
}

// NeedsActivityLevel says whether the state has anything of level 7 (ActivityLevel).
func (s *State) NeedsActivityLevel() bool { return s.Activity != nil }

// Gathers says whether a computer of the view gathers by the state: gathering on and none of its groups left out
// (regardless of case). When it starts is the agent's to judge (the start, and its own 14 days).
func (s *State) Gathers(v View) bool {
	if s.Activity == nil || !s.Activity.On {
		return false
	}
	for _, g := range v.Groups {
		if slices.ContainsFunc(s.Activity.LeftOut, func(l string) bool { return strings.EqualFold(l, g) }) {
			return false
		}
	}
	return true
}

// ActivityOn says whether a state has gathering on.
func (s *State) ActivityOn() bool { return s != nil && s.Activity != nil && s.Activity.On }

// Reannounced says whether next turns gathering on anew after held, as wmanager-sign shows it: held had it off or
// missing (or is none, as a state not held here), or next names another announced day. What a computer makes of
// it (its own 14 days from the notice it shows, and one enrolled later) is the agent's, part 44e-3: it keeps which
// announced day's notice it showed, not only the state it holds.
func Reannounced(held, next *State) bool {
	return next.ActivityOn() && (!held.ActivityOn() || held.Activity.Announced != next.Activity.Announced)
}

// AnnouncedOn is the announced day of the next state wmanager-sign signs after held, today its own local date:
// held's while gathering stays on, today when it turns on anew, "" while off.
func AnnouncedOn(held *State, on bool, today time.Time) string {
	switch {
	case !on:
		return ""
	case held.ActivityOn():
		return held.Activity.Announced
	default:
		return today.Format(DayLayout)
	}
}

// CheckActivityAfter checks next against the state held as wmanager-sign signs it: while gathering stays on, its
// announced day stays.
func CheckActivityAfter(held, next *State) error {
	if held.ActivityOn() && next.ActivityOn() && held.Activity.Announced != next.Activity.Announced {
		return bad("state: activity: the announced day moved from %s to %s while gathering stays on",
			held.Activity.Announced, next.Activity.Announced)
	}
	return nil
}

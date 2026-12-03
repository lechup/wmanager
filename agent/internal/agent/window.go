package agent

import (
	"slices"
	"time"

	"github.com/lechup/wmanager/verify"
)

// A maintenance window's times (v1.1, requirement 34): on each of its days, from its start to its end, in the
// computer's local time (the time's location); an end not after the start (as HH:mm) is the next day's.

// clockOf is the hour and minute of an HH:mm (checked by verify: a bad one is midnight).
func clockOf(s string) (int, int) {
	t, err := time.Parse("15:04", s)
	if err != nil {
		return 0, 0
	}
	return t.Hour(), t.Minute()
}

// occurrence is the window's occurrence that starts on the day of t: its start and end, and whether the day is one
// of its days.
func occurrence(w verify.Window, day time.Time) (start, end time.Time, ok bool) {
	if !slices.Contains(w.Days, day.Weekday().String()) {
		return time.Time{}, time.Time{}, false
	}
	sh, sm := clockOf(w.Start)
	eh, em := clockOf(w.End)
	y, mo, d := day.Date()
	endDay := d
	// Over midnight by the clock's times, as the payload's Test-WmInWindow, not by the instants: on the day the clocks
	// go forward, 02:00 is 03:00, and "02:00-03:00" would else run to the next day's 03:00
	if eh*60+em <= sh*60+sm {
		endDay = d + 1
	}
	start = clockAt(y, mo, d, sh, sm, day.Location())
	end = clockAt(y, mo, endDay, eh, em, day.Location())
	return start, end, true
}

// clockAt is the instant a day's HH:mm is, as the payload's clock rule reads it: one the clocks skip (going forward)
// is the change's moment, not an hour later (02:30 on that day is 03:00, as "02:00-02:30" is no time at all); one they
// repeat (going back) is its first.
func clockAt(y int, mo time.Month, d, h, m int, loc *time.Location) time.Time {
	t := time.Date(y, mo, d, h, m, 0, 0, loc)
	if t.Hour() != h || t.Minute() != m { // skipped: time.Date moved it past the change
		start, _ := t.ZoneBounds()
		return start
	}
	if e := t.Add(-time.Hour); e.Hour() == h && e.Minute() == m && e.Day() == t.Day() { // repeated: the first
		return e
	}
	return t
}

// WindowAt is the start and end of the window's occurrence t is in (ok false when it is in none): one that started
// that day, or the day before and goes past midnight.
func WindowAt(w verify.Window, t time.Time) (start, end time.Time, ok bool) {
	for _, back := range []int{0, 1} {
		y, mo, d := t.Date()
		day := time.Date(y, mo, d-back, 12, 0, 0, 0, t.Location())
		if s, e, ok := occurrence(w, day); ok && !t.Before(s) && t.Before(e) {
			return s, e, true
		}
	}
	return time.Time{}, time.Time{}, false
}

// NextWindow is the start of the window's first occurrence that starts after t (zero for a window without days).
func NextWindow(w verify.Window, t time.Time) time.Time {
	y, mo, d := t.Date()
	for i := 0; i <= 8; i++ {
		day := time.Date(y, mo, d+i, 12, 0, 0, 0, t.Location())
		if s, _, ok := occurrence(w, day); ok && s.After(t) {
			return s
		}
	}
	return time.Time{}
}

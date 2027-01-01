package verify_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/verify"
)

// withActivity is a state with gathering on: announced on 2027-01-04, starting 14 days later, the laptops left out.
func withActivity(t *testing.T) verify.State {
	t.Helper()
	s := state(t, newCompany(t), 1)
	s.Activity = &verify.Activity{On: true, Announced: "2027-01-04", Start: "2027-01-18",
		Notice: []verify.ActivityNotice{
			{Lang: "pl", Title: "Statystyki pracy", Text: "Od 18 stycznia zbieramy czas pracy.\n\nSzczegóły w regulaminie."},
			{Lang: "en", Title: "Work statistics", Text: "From 18 January the computers count active time."}},
		LeftOut: []string{"laptops"}}
	return s
}

// The state's level 7 (v1.5, requirement 44): the activity member checked; a state without it written as before,
// which an agent of v1.4 takes.
func TestStateActivity(t *testing.T) {
	s := withActivity(t)
	raw := marshal(t, s)
	got, err := verify.ParseState(raw)
	if err != nil {
		t.Fatal(err)
	}
	if !got.NeedsActivityLevel() || !got.ActivityOn() || got.Activity.Notice[0].Text != s.Activity.Notice[0].Text {
		t.Fatalf("%+v", got.Activity)
	}
	if verify.ActivityLevel != 7 || verify.ActivityNoticeDays != 14 {
		t.Fatal("the level or the days")
	}
	plain := state(t, newCompany(t), 1)
	if b := string(marshal(t, plain)); strings.Contains(b, `"activity"`) {
		t.Fatalf("a state without level 7: %s", b)
	}
	if p, _ := verify.ParseState(marshal(t, plain)); p.NeedsActivityLevel() || p.ActivityOn() {
		t.Fatal("a plain state needs level 7")
	}
	// Off: no announced day; its start and notice may stay (the panel keeps them), none needed
	off := withActivity(t)
	off.Activity.On, off.Activity.Announced = false, ""
	if _, err := verify.ParseState(marshal(t, off)); err != nil {
		t.Fatalf("off: %v", err)
	}
	off.Activity.Start, off.Activity.Notice = "", []verify.ActivityNotice{}
	if p, err := verify.ParseState(marshal(t, off)); err != nil || !p.NeedsActivityLevel() || p.ActivityOn() {
		t.Fatalf("off, nothing kept: %v", err)
	}

	for name, edit := range map[string]func(a *verify.Activity){
		"a start 13 days after":      func(a *verify.Activity) { a.Start = "2027-01-17" },
		"a start before":             func(a *verify.Activity) { a.Start = "2027-01-01" },
		"no start":                   func(a *verify.Activity) { a.Start = "" },
		"not a day":                  func(a *verify.Activity) { a.Start = "2027-1-18" },
		"no such day":                func(a *verify.Activity) { a.Start = "2027-02-30" },
		"no announced day":           func(a *verify.Activity) { a.Announced = "" },
		"an announced time":          func(a *verify.Activity) { a.Announced = "2027-01-04T10:00:00Z" },
		"announced while off":        func(a *verify.Activity) { a.On = false },
		"no notice":                  func(a *verify.Activity) { a.Notice = []verify.ActivityNotice{} },
		"a language twice":           func(a *verify.Activity) { a.Notice[1].Lang = "pl" },
		"another language":           func(a *verify.Activity) { a.Notice[1].Lang = "hu" },
		"a language's case":          func(a *verify.Activity) { a.Notice[1].Lang = "EN" },
		"no title":                   func(a *verify.Activity) { a.Notice[0].Title = "" },
		"a title of two lines":       func(a *verify.Activity) { a.Notice[0].Title = "Work\nstatistics" },
		"a title too long":           func(a *verify.Activity) { a.Notice[0].Title = strings.Repeat("a", verify.MaxNoticeTitle+1) },
		"a text too long":            func(a *verify.Activity) { a.Notice[0].Text = strings.Repeat("ą", verify.MaxNoticeText+1) },
		"a text spaced around":       func(a *verify.Activity) { a.Notice[0].Text += " " },
		"a text with a carriage":     func(a *verify.Activity) { a.Notice[0].Text = "One\r\nTwo" },
		"a text with a tab":          func(a *verify.Activity) { a.Notice[0].Text = "One\tTwo" },
		"a text with an invisible":   func(a *verify.Activity) { a.Notice[0].Text = "One​Two" },
		"a text with a bidi control": func(a *verify.Activity) { a.Notice[0].Text = "One‮Two" },
		"a group left out twice":     func(a *verify.Activity) { a.LeftOut = []string{"laptops", "Laptops"} },
		"a variation selector":       func(a *verify.Activity) { a.Notice[0].Text = "One\ufe0fTwo" },
		"a grapheme joiner":          func(a *verify.Activity) { a.Notice[0].Text = "One\u034fTwo" },
		"a text of 101 lines":        func(a *verify.Activity) { a.Notice[0].Text = "a" + strings.Repeat("\n", verify.MaxNoticeLines) + "b" },
		"a bad group":                func(a *verify.Activity) { a.LeftOut = []string{"a/b"} },
	} {
		s := withActivity(t)
		edit(s.Activity)
		if _, err := verify.ParseState(marshal(t, s)); !errors.Is(err, verify.ErrStatement) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// At the limits: taken
	s = withActivity(t)
	s.Activity.Notice[0].Title = strings.Repeat("ą", verify.MaxNoticeTitle)
	s.Activity.Notice[0].Text = strings.Repeat("ą", verify.MaxNoticeText-verify.MaxNoticeLines) + strings.Repeat("\n", verify.MaxNoticeLines-1) + "ą"
	s.Activity.Start = "2027-01-18"
	if _, err := verify.ParseState(marshal(t, s)); err != nil {
		t.Fatalf("at the limits: %v", err)
	}
	// Each member written out
	for name, edit := range map[string]func(string) string{
		"no left_out":   func(b string) string { return strings.Replace(b, `,"left_out":["laptops"]`, ``, 1) },
		"null left_out": func(b string) string { return strings.Replace(b, `"left_out":["laptops"]`, `"left_out":null`, 1) },
		"no announced":  func(b string) string { return strings.Replace(b, `"announced":"2027-01-04",`, ``, 1) },
	} {
		b := edit(string(raw))
		if b == string(raw) {
			t.Fatalf("%s: not edited", name)
		}
		if _, err := verify.ParseState([]byte(b)); !errors.Is(err, verify.ErrStatement) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Who gathers: gathering on, none of the computer's groups (its own or default ones) left out, regardless of case.
func TestActivityGathers(t *testing.T) {
	s := withActivity(t)
	s.Computers = append(s.Computers, verify.Computer{ID: strings.Repeat("ef", 32), Name: "LAPTOP-04", Groups: []string{"Laptops"}})
	office, laptop := s.ViewOf(s.Computers[0].ID), s.ViewOf(strings.Repeat("ef", 32))
	if !s.Gathers(office) || s.Gathers(laptop) {
		t.Fatalf("on: %v %v", s.Gathers(office), s.Gathers(laptop))
	}
	s.Default = []string{"laptops"}
	if s.Gathers(s.ViewOf(s.Computers[0].ID)) {
		t.Fatal("a default group left out")
	}
	s.Default = []string{}
	s.Activity.On = false
	if s.Gathers(office) {
		t.Fatal("off")
	}
	s.Activity = nil
	if s.Gathers(office) {
		t.Fatal("none")
	}
}

// The announced day: wmanager-sign's own, kept while gathering stays on, new when it turns on anew; a computer
// counts its own 14 days when it is new (Reannounced).
func TestActivityAnnounced(t *testing.T) {
	today := time.Date(2027, 2, 1, 15, 0, 0, 0, time.Local)
	on := withActivity(t)
	off := withActivity(t)
	off.Activity.On, off.Activity.Announced = false, ""
	plain := state(t, newCompany(t), 1)
	for name, c := range map[string]struct {
		held *verify.State
		on   bool
		want string
	}{
		"first, on":       {nil, true, "2027-02-01"},
		"after none, on":  {&plain, true, "2027-02-01"},
		"after off, on":   {&off, true, "2027-02-01"},
		"stays on":        {&on, true, "2027-01-04"},
		"turned off":      {&on, false, ""},
		"stays off":       {&off, false, ""},
		"first, not on":   {nil, false, ""},
		"after none, off": {&plain, false, ""},
	} {
		if got := verify.AnnouncedOn(c.held, c.on, today); got != c.want {
			t.Errorf("%s: %q", name, got)
		}
	}
	moved := withActivity(t)
	moved.Activity.Announced, moved.Activity.Start = "2027-01-05", "2027-01-19"
	if err := verify.CheckActivityAfter(&on, &moved); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("moved while on: %v", err)
	}
	for name, c := range map[string][2]*verify.State{"kept": {&on, &on}, "after off": {&off, &moved}, "after none": {&plain, &moved},
		"first": {nil, &moved}, "turned off": {&on, &off}} {
		if err := verify.CheckActivityAfter(c[0], c[1]); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, c := range map[string]struct {
		held, next *verify.State
		want       bool
	}{
		"first, on": {nil, &on, true}, "after none": {&plain, &on, true}, "after off": {&off, &on, true},
		"stays on": {&on, &on, false}, "moved": {&on, &moved, true}, "turned off": {&on, &off, false}, "none": {&on, &plain, false},
	} {
		if got := verify.Reannounced(c.held, c.next); got != c.want {
			t.Errorf("reannounced, %s: %v", name, got)
		}
	}
}

// A draft's activity: its form checked, its announced day left to wmanager-sign.
func TestDraftActivity(t *testing.T) {
	s := withActivity(t)
	d := verify.DraftOf(&s)
	d.Activity.Announced = ""
	if err := d.Check(); err != nil {
		t.Fatalf("on: %v", err)
	}
	d.Activity = &verify.Activity{On: true, Start: "2027-01-18"}
	if err := d.Check(); !errors.Is(err, verify.ErrStatement) || !strings.Contains(err.Error(), "on without a start or a notice") {
		t.Fatalf("on without a notice: %v", err)
	}
	d.Activity = &verify.Activity{On: true, Notice: s.Activity.Notice}
	if err := d.Check(); !errors.Is(err, verify.ErrStatement) || !strings.Contains(err.Error(), "on without a start or a notice") {
		t.Fatalf("on without a start: %v", err)
	}
	d.Activity = &verify.Activity{On: false}
	if err := d.Check(); err != nil || d.Filled().Activity.Notice == nil || d.Filled().Activity.LeftOut == nil {
		t.Fatalf("off: %v", err)
	}
	d.Activity = &verify.Activity{On: true, Start: "18.01.2027", Notice: s.Activity.Notice}
	if err := d.Check(); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("a bad start: %v", err)
	}
}

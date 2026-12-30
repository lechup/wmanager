// Package activity is the agent's side of requirement 44, the statistics of the computers' use (docs/v1.5.md, part
// 44a): what the helper in an employee's session samples every 5 seconds, the service's checks of it, and the day's
// sums per person, kept on the computer until they are sent. It gathers no screenshot, no keystroke, no address, no
// window title but a browser's page title, and nothing of an account that isn't an employee's.
package activity

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Sample is what the helper in a session gives the service every 5 seconds, one line of JSON of this shape. The
// helper runs as the employee, so a sample is the employee's to change: the service takes only this shape, within
// its limits, at most one per 5 seconds (docs/v1.5.md, "The helper is the employee's own").
type Sample struct {
	// Idle is the milliseconds since the session's last input (GetLastInputInfo)
	Idle int64 `json:"idle"`
	// Program is the foreground window's program, its path; "" with Kind telling why
	Program string `json:"program"`
	// Name is its file's description or product name, from its version information
	Name string `json:"name"`
	// Kind is "" for a program of its own, KindStore for a Store program's frame whose program isn't found,
	// KindElevated for a window the session's token can't query, KindNone for no foreground window
	Kind string `json:"kind"`
	// Title is a browser's page title (PageOf), App a site opened as an app; both "" for any other window
	Title string `json:"title"`
	App   string `json:"app"`
}

// The kinds of a foreground window without a program's path
const (
	KindStore    = "store"    // a frame of ApplicationFrameHost.exe whose program isn't found among its children
	KindElevated = "elevated" // a window the session's token may not query
	KindNone     = "none"     // no foreground window
)

// The limits of a sample
const (
	MaxLine    = 4096 // bytes of a line
	MaxPath    = 1024 // characters of a program's path
	MaxName    = 200  // characters of its name
	ActiveIdle = 60 * 1000
)

// ParseSample reads one line of the helper: its shape exactly (no other member), within its limits.
func ParseSample(line []byte) (Sample, error) {
	var s Sample
	if len(line) > MaxLine {
		return s, fmt.Errorf("a sample of %d bytes, over %d", len(line), MaxLine)
	}
	if !utf8.Valid(line) {
		return s, errors.New("a sample not in UTF-8")
	}
	d := json.NewDecoder(bytes.NewReader(line))
	d.DisallowUnknownFields()
	if err := d.Decode(&s); err != nil {
		return Sample{}, fmt.Errorf("a sample: %w", err)
	}
	if d.More() {
		return Sample{}, errors.New("a sample with more after it")
	}
	if err := s.check(); err != nil {
		return Sample{}, err
	}
	return s, nil
}

func (s Sample) check() error {
	switch {
	case s.Idle < 0:
		return errors.New("a sample's idle time below 0")
	case !plain(s.Program, MaxPath), !plain(s.Name, MaxName), !plain(s.Title, MaxTitle), !plain(s.App, MaxTitle):
		return errors.New("a sample's text too long or with control characters")
	}
	switch s.Kind {
	case "":
		if s.Program == "" {
			return errors.New("a sample with neither a program nor a kind")
		}
	case KindStore, KindElevated, KindNone:
		if s.Program != "" || s.Name != "" {
			return fmt.Errorf("a sample of kind %s with a program", s.Kind)
		}
	default:
		return fmt.Errorf("a sample of kind %q", s.Kind)
	}
	if (s.Title != "" || s.App != "") && !IsBrowser(s.Program) {
		return errors.New("a page title from a program that isn't a browser")
	}
	if s.Title != "" && s.App != "" {
		return errors.New("a sample with both a page title and an app")
	}
	return nil
}

func plain(s string, max int) bool {
	return utf8.RuneCountInString(s) <= max && !strings.ContainsFunc(s, unicode.IsControl)
}

// Active says whether the sample's moment counts as active: an input under 60 seconds old, the session not locked
// (the lock is the service's to know, from Windows' notices and WTSSessionInfoEx, never the helper's).
func (s Sample) Active(locked bool) bool { return !locked && s.Idle < ActiveIdle }

// Line is the sample as the helper writes it: its texts without control characters and within their limits, one line
// of JSON within MaxLine (a page title, then the program's name, left out where the line would be longer).
func (s Sample) Line() []byte {
	s.Program, s.Name = fit(s.Program, MaxPath), fit(s.Name, MaxName)
	s.Title, s.App = fit(s.Title, MaxTitle), fit(s.App, MaxTitle)
	if s.Program == "" && s.Kind == "" {
		s.Kind = KindNone
	}
	if s.Kind != "" {
		s.Program, s.Name = "", ""
	}
	if !IsBrowser(s.Program) || s.Title != "" && s.App != "" {
		s.Title, s.App = "", ""
	}
	for i := 0; ; i++ {
		var b bytes.Buffer
		e := json.NewEncoder(&b)
		e.SetEscapeHTML(false)
		if e.Encode(s) != nil {
			return nil
		}
		line := bytes.TrimSuffix(b.Bytes(), []byte("\n"))
		if len(line) <= MaxLine || i == 3 {
			return line
		}
		switch i {
		case 0:
			s.Title, s.App = "", ""
		case 1:
			s.Name = ""
		case 2: // a path that long isn't one
			s.Program, s.Kind = "", KindNone
		}
	}
}

// fit drops a text's control characters and cuts it to max characters.
func fit(s string, max int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, strings.ToValidUTF8(s, ""))
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return s
}

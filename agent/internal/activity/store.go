package activity

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"time"
)

// KeepDays is how long the days are kept on the computer, given the server or not (docs/v1.5.md, "How it reaches the
// server"; decided 2026-12-31: a day changed later is given again whole).
const KeepDays = 14

// Store keeps the days' sums in a folder of the agent's own (only SYSTEM and the administrators read it), a file
// per date, so a restarted service goes on with its day and a computer that can't reach the server keeps them.
type Store struct {
	Dir string
}

var dayFile = regexp.MustCompile(`^activity-(\d{4}-\d{2}-\d{2})\.json$`)

func (st Store) path(date string) string { return filepath.Join(st.Dir, "activity-"+date+".json") }

// Save writes a date's days, in place of the file there (a new one written, then renamed over it).
func (st Store) Save(date string, days []Day) error {
	if _, err := time.Parse(time.DateOnly, date); err != nil {
		return fmt.Errorf("the date %q: %w", date, err)
	}
	b, err := json.Marshal(days)
	if err != nil {
		return err
	}
	return st.write(st.path(date), b)
}

// write writes a file of the folder's whole to disk before it takes its name: a power cut leaves the old file or the
// new one.
func (st Store) write(path string, b []byte) error {
	if err := os.MkdirAll(st.Dir, 0o700); err != nil {
		return err
	}
	tmp := path + ".new"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp)
		return err
	}
	// Windows refuses to rename over a file open (the agent reading a date to give it): again a few times
	for range renameTries - 1 {
		if err = os.Rename(tmp, path); err == nil {
			return nil
		}
		time.Sleep(renameWait)
	}
	return os.Rename(tmp, path)
}

// renameTries is how often a write tries to take a file's name, renameWait the time between.
const (
	renameTries = 10
	renameWait  = 50 * time.Millisecond
)

// Load reads a date's days (none: an empty list).
func (st Store) Load(date string) ([]Day, error) {
	b, err := os.ReadFile(st.path(date))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var days []Day
	if err := json.Unmarshal(b, &days); err != nil {
		return nil, fmt.Errorf("%s: %w", st.path(date), err)
	}
	for _, d := range days {
		if d.Date != date {
			return nil, fmt.Errorf("%s holds a day of %s", st.path(date), d.Date)
		}
	}
	return days, nil
}

// Dates gives the dates kept, in order.
func (st Store) Dates() ([]string, error) {
	entries, err := os.ReadDir(st.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var dates []string
	for _, e := range entries {
		if m := dayFile.FindStringSubmatch(e.Name()); m != nil && e.Type().IsRegular() {
			dates = append(dates, m[1])
		}
	}
	slices.Sort(dates)
	return dates, nil
}

// Prune removes the dates older than KeepDays before today (the computer's date), and what a write cut short left.
// A date after today stays: the clock may be the one that is wrong now (set back), the days not yet given; one
// written while it was ahead stays until its KeepDays too, and isn't given before its date is over (part 44c-2).
func (st Store) Prune(today string) error {
	t, err := time.Parse(time.DateOnly, today)
	if err != nil {
		return err
	}
	oldest := t.AddDate(0, 0, -KeepDays).Format(time.DateOnly)
	dates, err := st.Dates()
	if err != nil {
		return err
	}
	var errs []error
	for _, d := range dates {
		if d < oldest {
			if err := os.Remove(st.path(d)); err != nil && !errors.Is(err, fs.ErrNotExist) {
				errs = append(errs, err)
			}
		}
	}
	left, _ := filepath.Glob(filepath.Join(st.Dir, "activity-*.json.new"))
	for _, f := range left {
		os.Remove(f)
	}
	return errors.Join(errs...)
}

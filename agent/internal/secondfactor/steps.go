package secondfactor

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sync"
)

// Steps keeps each account's last TOTP step taken, in a file of the agent's own folder (where only SYSTEM and the
// administrators write), so a code taken once isn't taken again, after a restart either.
type Steps struct {
	Path string

	mu   sync.Mutex
	last map[string]int64 // read once, then kept
}

// StepsFile is the file's name in the agent's folder.
const StepsFile = "second-factor-steps.json"

// maxAccounts is the most accounts the file keeps: a computer's covered accounts are far fewer.
const maxAccounts = 1024

var sidForm = regexp.MustCompile(`^S-1-[0-9]+(-[0-9]+){1,15}$`)

// Last is the account's last step taken, 0 none.
func (s *Steps) Last(sid string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return 0, err
	}
	return s.last[sid], nil
}

// Take keeps a step as the account's last, written before it returns.
func (s *Steps) Take(sid string, step int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.load(); err != nil {
		return err
	}
	if !sidForm.MatchString(sid) {
		return fmt.Errorf("second factor: not an account's SID: %.80q", sid)
	}
	if _, ok := s.last[sid]; !ok && len(s.last) >= maxAccounts {
		return fmt.Errorf("second factor: the steps of more than %d accounts", maxAccounts)
	}
	next := make(map[string]int64, len(s.last)+1)
	for k, v := range s.last {
		next[k] = v
	}
	next[sid] = step
	b, err := json.Marshal(next, json.Deterministic(true))
	if err != nil {
		return err
	}
	tmp := s.Path + ".new"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.Path); err != nil {
		os.Remove(tmp)
		return err
	}
	s.last = next
	return nil
}

// load reads the file once; none yet is no step taken. One that can't be read refuses every code (fail closed).
func (s *Steps) load() error {
	if s.last != nil {
		return nil
	}
	b, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		s.last = map[string]int64{}
		return nil
	}
	if err != nil {
		return err
	}
	m := map[string]int64{}
	if err := json.Unmarshal(b, &m, json.RejectUnknownMembers(true)); err != nil {
		return fmt.Errorf("second factor: %s: %w", filepath.Base(s.Path), err)
	}
	for k := range m {
		if !sidForm.MatchString(k) {
			return fmt.Errorf("second factor: %s: not an account's SID: %.80q", filepath.Base(s.Path), k)
		}
	}
	s.last = m
	return nil
}

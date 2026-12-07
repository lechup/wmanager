package statements

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

func (e *env) mark(by *softkey.Key, typ, action, computer string, at time.Time) verify.Signed {
	e.t.Helper()
	raw, err := verify.Marshal(verify.Mark{Format: 1, Type: typ, SignedAt: at.UTC().Truncate(time.Second),
		Company: e.chain.CompanyID(), Computer: computer, Admins: 1, Action: action})
	if err != nil {
		e.t.Fatal(err)
	}
	s, err := by.SignStatement(raw, softkey.Options{})
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

// A lost computer's marks (v1.2, requirement 30): an administrator's, of a computer of the company, each signed after
// the newest held; the draft done with; the audit log; the newest handed after the time given.
func TestMarks(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	pc, otherPC := strings.Repeat("a1", 32), strings.Repeat("b2", 32)
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'PC-01'), ($3, $4, '\x01', 'PC-02')`,
			pc, e.company, otherPC, e.other)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now().UTC().Truncate(time.Second)
	other, _ := softkey.New(verify.ES256)
	for name, c := range map[string]struct {
		signed  verify.Signed
		account string
		want    error
	}{
		"a key not in the list": {e.mark(other, "lost", "lock", pc, t0), e.admin, verify.ErrSignature},
		"a person":              {e.mark(e.key, "lost", "lock", pc, t0), e.person, ErrNotAdmin},
		"another's company":     {e.mark(e.key, "lost", "lock", pc, t0), e.outside, ErrNotMember},
		"another company's pc":  {e.mark(e.key, "lost", "lock", otherPC, t0), e.admin, ErrNoComputer},
		"a stop as a mark":      {e.stop(e.key, strings.Repeat("1a", 16), pc), e.admin, verify.ErrStatement},
		"an unknown computer":   {e.mark(e.key, "found", "", strings.Repeat("c3", 32), t0), e.admin, ErrNoComputer},
	} {
		if err := SubmitMark(ctx, e.s, c.account, e.company, c.signed, ""); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	draft, err := SaveDraft(ctx, e.s, e.admin, e.company, "lost", []byte(`{"computer":"`+pc+`","action":"lock"}`))
	if err != nil {
		t.Fatal(err)
	}
	lost := e.mark(e.key, "lost", "lock", pc, t0)
	if err := SubmitMark(ctx, e.s, e.admin, e.company, lost, draft); err != nil {
		t.Fatal(err)
	}
	if ds, _ := Drafts(ctx, e.s, e.admin, e.company); len(ds) != 0 {
		t.Fatal("the mark's draft still waits")
	}
	if err := SubmitMark(ctx, e.s, e.admin, e.company, lost, ""); !errors.Is(err, ErrOlderMark) {
		t.Fatalf("the same again: %v", err)
	}
	if err := SubmitMark(ctx, e.s, e.admin, e.company, e.mark(e.key, "found", "", pc, t0.Add(-time.Hour)), ""); !errors.Is(err, ErrOlderMark) {
		t.Fatalf("an older found: %v", err)
	}
	// A draft of another type isn't this one's: refused, nothing kept
	stopDraft, _ := SaveDraft(ctx, e.s, e.admin, e.company, "stop", []byte(`{}`))
	if err := SubmitMark(ctx, e.s, e.admin, e.company, e.mark(e.key, "found", "", pc, t0.Add(time.Minute)), stopDraft); !errors.Is(err, ErrNoDraft) {
		t.Fatalf("a stop's draft: %v", err)
	}
	wipe := e.mark(e.key, "lost", "wipe", pc, t0.Add(2*time.Minute))
	if err := SubmitMark(ctx, e.s, e.admin, e.company, wipe, ""); err != nil {
		t.Fatal(err)
	}
	// Handed: the newest after the time given
	for _, c := range []struct {
		after time.Time
		want  *verify.Signed
	}{{time.Time{}, &wipe}, {t0, &wipe}, {t0.Add(2 * time.Minute), nil}} {
		got, err := NewestMark(ctx, e.s, pc, c.after)
		if err != nil || (got == nil) != (c.want == nil) || (got != nil && got.Hash() != c.want.Hash()) {
			t.Errorf("after %v: %v %v", c.after, got, err)
		}
	}
	// Listed for a member, the newest first; not for another company's
	ms, err := Marks(ctx, e.s, e.person, e.company, "")
	if err != nil || len(ms) != 2 || ms[0].Action != "wipe" || ms[1].Action != "lock" || ms[0].Computer != pc {
		t.Fatalf("the marks: %+v %v", ms, err)
	}
	if _, err := Marks(ctx, e.s, e.outside, e.company, ""); !errors.Is(err, ErrNotMember) {
		t.Fatalf("another company's member: %v", err)
	}
	// The audit log: who signed what
	recs, err := audit.Read(ctx, e.s, store.System, audit.CompanyChain(e.company))
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for _, r := range recs {
		if strings.HasPrefix(r.Entry.Action, "lost.") || strings.HasPrefix(r.Entry.Action, "found.") {
			seen = append(seen, r.Entry.Action+":"+r.Entry.Details["action"].(string)+":"+r.Entry.Details["administrator"].(string))
		}
	}
	if strings.Join(seen, " ") != "lost.signed:lock:Anna lost.signed:wipe:Anna" {
		t.Fatalf("the audit log: %v", seen)
	}
}

package statements

import (
	"context"
	"encoding/hex"
	"errors"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/chains"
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
		"signed in an hour":     {e.mark(e.key, "lost", "lock", pc, t0.Add(time.Hour)), e.admin, ErrMarkAhead},
	} {
		if err := SubmitMark(ctx, e.s, c.account, e.company, c.signed, "", time.Now()); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	draft, err := SaveDraft(ctx, e.s, e.admin, e.company, "lost", []byte(`{"computer":"`+pc+`","action":"lock"}`))
	if err != nil {
		t.Fatal(err)
	}
	lost := e.mark(e.key, "lost", "lock", pc, t0)
	if err := SubmitMark(ctx, e.s, e.admin, e.company, lost, draft, time.Now()); err != nil {
		t.Fatal(err)
	}
	if ds, _ := Drafts(ctx, e.s, e.admin, e.company); len(ds) != 0 {
		t.Fatal("the mark's draft still waits")
	}
	if err := SubmitMark(ctx, e.s, e.admin, e.company, lost, "", time.Now()); !errors.Is(err, ErrOlderMark) {
		t.Fatalf("the same again: %v", err)
	}
	if err := SubmitMark(ctx, e.s, e.admin, e.company, e.mark(e.key, "found", "", pc, t0.Add(-time.Hour)), "", time.Now()); !errors.Is(err, ErrOlderMark) {
		t.Fatalf("an older found: %v", err)
	}
	// A draft of another type isn't this one's: refused, nothing kept
	stopDraft, _ := SaveDraft(ctx, e.s, e.admin, e.company, "stop", []byte(`{}`))
	if err := SubmitMark(ctx, e.s, e.admin, e.company, e.mark(e.key, "found", "", pc, t0.Add(time.Minute)), stopDraft, time.Now()); !errors.Is(err, ErrNoDraft) {
		t.Fatalf("a stop's draft: %v", err)
	}
	found := e.mark(e.key, "found", "", pc, t0.Add(time.Minute))
	if err := SubmitMark(ctx, e.s, e.admin, e.company, found, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	wipe := e.mark(e.key, "lost", "wipe", pc, t0.Add(2*time.Minute))
	if err := SubmitMark(ctx, e.s, e.admin, e.company, wipe, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	// Handed: the newest after the time given
	for _, c := range []struct {
		after time.Time
		want  *verify.Signed
	}{{time.Time{}, &wipe}, {t0, &wipe}, {t0.Add(2 * time.Minute), nil}} {
		got, err := NewestMark(ctx, e.s, e.company, pc, c.after)
		if err != nil || (got == nil) != (c.want == nil) || (got != nil && got.Hash() != c.want.Hash()) {
			t.Errorf("after %v: %v %v", c.after, got, err)
		}
	}
	// Listed for a member, the newest first; not for another company's
	ms, err := Marks(ctx, e.s, e.person, e.company, "", false)
	if err != nil || len(ms) != 3 || ms[0].Action != "wipe" || ms[1].Type != "found" || ms[2].Action != "lock" || ms[0].Computer != pc || ms[0].Ended {
		t.Fatalf("the marks: %+v %v", ms, err)
	}
	if _, err := Marks(ctx, e.s, e.outside, e.company, "", false); !errors.Is(err, ErrNotMember) {
		t.Fatalf("another company's member: %v", err)
	}
	// The audit log: who signed what
	recs, _, err := audit.Read(ctx, e.s, store.System, audit.CompanyChain(e.company))
	if err != nil {
		t.Fatal(err)
	}
	var seen []string
	for _, r := range recs {
		if strings.HasPrefix(r.Entry.Action, "lost.") || strings.HasPrefix(r.Entry.Action, "found.") {
			action, _ := r.Entry.Details["action"].(string)
			seen = append(seen, r.Entry.Action+":"+action+":"+r.Entry.Details["administrator"].(string))
		}
	}
	if strings.Join(seen, " ") != "lost.signed:lock:Anna found.signed::Anna lost.signed:wipe:Anna" {
		t.Fatalf("the audit log: %v", seen)
	}

	// An admin list without Anna's key ends her marks: the newest isn't handed, nor an older in its place; the panel
	// sees them ended. Bob signs again under the new list.
	bob, _ := softkey.New(verify.ES256)
	h := e.chain.Signed[0].Hash()
	raw, _ := verify.Marshal(verify.Admins{Format: 1, Type: "admins", SignedAt: t0, Company: e.chain.CompanyID(), Sequence: 2,
		Previous: hex.EncodeToString(h[:]), Administrators: []verify.Administrator{{Name: "Bob", Keys: []verify.Key{bob.ListKey()}}}})
	next, _ := e.key.SignStatement(raw, softkey.Options{})
	if e.chain, err = chains.Append(ctx, e.s, e.admin, e.company, next); err != nil {
		t.Fatal(err)
	}
	if got, err := NewestMark(ctx, e.s, e.company, pc, time.Time{}); got != nil || err != nil {
		t.Fatalf("an ended mark handed: %v %v", got, err)
	}
	if ms, err := Marks(ctx, e.s, e.admin, e.company, pc, false); err != nil || !ms[0].Ended || !ms[2].Ended {
		t.Fatalf("not ended: %+v %v", ms, err)
	}
	again, _ := verify.Marshal(verify.Mark{Format: 1, Type: "lost", SignedAt: t0.Add(3 * time.Minute), Company: e.chain.CompanyID(),
		Computer: pc, Admins: 2, Action: "wipe"})
	signedAgain, _ := bob.SignStatement(again, softkey.Options{})
	if err := SubmitMark(ctx, e.s, e.admin, e.company, signedAgain, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	if got, err := NewestMark(ctx, e.s, e.company, pc, t0.Add(2*time.Minute)); err != nil || got == nil || got.Hash() != signedAgain.Hash() {
		t.Fatalf("signed again: %v %v", got, err)
	}
}

// A computer's step reports on its marks (v1.2, requirement 30): only a known step of one of its marks; the detail
// made one line and cut; the newest shown; in the audit log.
func TestMarkSteps(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	pc := strings.Repeat("a1", 32)
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'PC-01'), ($3, $2, '\x01', 'PC-02')`,
			pc, e.company, strings.Repeat("b2", 32))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	lost := e.mark(e.key, "lost", "lock", pc, time.Now())
	if err := SubmitMark(ctx, e.s, e.admin, e.company, lost, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	h := lost.Hash()
	if st, err := LastMarkStep(ctx, e.s, e.person, e.company, pc); st != nil || err != nil {
		t.Fatalf("before any: %+v %v", st, err)
	}
	for name, c := range map[string]struct {
		computer string
		mark     [32]byte
		step     string
	}{"an unknown step": {pc, h, "exploded"}, "another computer's": {strings.Repeat("b2", 32), h, "locked"}, "no such mark": {pc, [32]byte{1}, "locked"}} {
		if err := ReportMarkStep(ctx, e.s, e.company, c.computer, c.mark, c.step, "", time.Now()); !errors.Is(err, ErrMarkStep) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := ReportMarkStep(ctx, e.s, e.company, pc, h, "locking", "kept\n{A}\u202e"+strings.Repeat("x", MaxMarkDetail), time.Now()); err != nil {
		t.Fatal(err)
	}
	for range 3 { // the same step again: the row only
		if err := ReportMarkStep(ctx, e.s, e.company, pc, h, "locked", "restarting", time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	st, err := LastMarkStep(ctx, e.s, e.person, e.company, pc)
	if err != nil || st == nil || st.Step != "locked" || st.Detail != "restarting" || st.Mark != hex.EncodeToString(h[:]) {
		t.Fatalf("the last step: %+v %v", st, err)
	}
	recs, _, _ := audit.Read(ctx, e.s, store.System, audit.CompanyChain(e.company))
	var steps []string
	for _, r := range recs {
		if r.Entry.Action == "lost.step" {
			d, _ := r.Entry.Details["detail"].(string)
			steps = append(steps, r.Entry.Details["step"].(string))
			if r.Entry.Actor != "computer:"+pc || strings.ContainsAny(d, "\n\u202e") || len([]rune(d)) > MaxMarkDetail {
				t.Errorf("the entry: %+v", r.Entry)
			}
		}
	}
	if strings.Join(steps, " ") != "locking locked" {
		t.Fatalf("the audit log: %v", steps)
	}
}

// A computer's step reports within the limit: steps taken in turn (each an audit entry) stop adding entries at
// MaxMarkStepsHour an hour, each later one still shown as the last step; the same step again (no entry) is taken past
// it; an hour on, the computer adds entries again.
func TestMarkStepsBounded(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	pc := strings.Repeat("a1", 32)
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'PC-01')`, pc, e.company)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	lost := e.mark(e.key, "lost", "lock", pc, time.Now())
	if err := SubmitMark(ctx, e.s, e.admin, e.company, lost, "", time.Now()); err != nil {
		t.Fatal(err)
	}
	h := lost.Hash()
	entries := func() int {
		t.Helper()
		recs, _, err := audit.Read(ctx, e.s, store.System, audit.CompanyChain(e.company))
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		for _, r := range recs {
			if r.Entry.Action == "lost.step" {
				n++
			}
		}
		return n
	}
	var limit MarkStepLimit
	at := time.Now()
	steps := []string{"locking", "locked"}
	for i := range 100 {
		// Steps in turn: each an entry, up to the limit; past it, each still the computer's last step, with none
		if err := limit.Report(ctx, e.s, e.company, pc, h, steps[i%2], strings.Repeat("x", MaxMarkDetail-1)+strconv.Itoa(i%10),
			at.Add(time.Duration(i)*time.Second)); err != nil {
			t.Fatalf("step %d: %v", i+1, err)
		}
	}
	if n := entries(); n != MaxMarkStepsHour {
		t.Fatalf("%d lost.step entries, want %d", n, MaxMarkStepsHour)
	}
	// The newest is shown, past the limit too
	if st, err := LastMarkStep(ctx, e.s, e.person, e.company, pc); err != nil || st == nil || st.Step != steps[99%2] ||
		!strings.HasSuffix(st.Detail, "9") || st.At.Sub(at.Add(99*time.Second)).Abs() > time.Millisecond {
		t.Fatalf("the last step: %+v %v", st, err)
	}
	// The same step again: no entry, taken
	if err := limit.Report(ctx, e.s, e.company, pc, h, "locked", "again", at.Add(200*time.Second)); err != nil {
		t.Fatalf("the same step again past the limit: %v", err)
	}
	// An hour from the first, the limit's over: the same step again (within MarkStepAgain of the last, not logged) is
	// logged, an entry and an event; again after it, neither
	events := func() int {
		t.Helper()
		var n int
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT count(*) FROM company_events WHERE company_id = $1 AND kind = 'lost_step'`, e.company).Scan(&n)
		}); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if n := events(); n != MaxMarkStepsHour {
		t.Fatalf("%d lost_step events past the limit, want %d", n, MaxMarkStepsHour)
	}
	if err := limit.Report(ctx, e.s, e.company, pc, h, "locked", "", at.Add(time.Hour+time.Second)); err != nil ||
		entries() != MaxMarkStepsHour+1 || events() != MaxMarkStepsHour+1 {
		t.Fatalf("an hour on: %v, %d entries, %d events", err, entries(), events())
	}
	if err := limit.Report(ctx, e.s, e.company, pc, h, "locked", "", at.Add(time.Hour+2*time.Second)); err != nil ||
		entries() != MaxMarkStepsHour+1 || events() != MaxMarkStepsHour+1 {
		t.Fatalf("an hour on, again: %v, %d entries, %d events", err, entries(), events())
	}
	if len(limit.of) != 1 {
		t.Fatalf("%d windows kept", len(limit.of))
	}
}

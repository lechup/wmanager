package feed_test

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/server/internal/audit"
	"github.com/lechup/wmanager/server/internal/feed"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/server/internal/store/storetest"
)

type env struct {
	t    *testing.T
	s    *store.Store
	acme string
	pc   string
}

func (e *env) exec(sql string, args ...any) {
	e.t.Helper()
	if err := e.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		_, err := tx.Exec(context.Background(), sql, args...)
		return err
	}); err != nil {
		e.t.Fatalf("%s: %v", sql, err)
	}
}

func setup(t *testing.T) *env {
	e := &env{t: t, s: storetest.New(t), pc: strings.Repeat("a", 64)}
	if err := e.s.Tx(context.Background(), store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(context.Background(), `INSERT INTO companies (name) VALUES ('Acme') RETURNING id`).Scan(&e.acme)
	}); err != nil {
		t.Fatal(err)
	}
	return e
}

// events numbers the company's events and gives those after seq.
func (e *env) events(after int64) []feed.Event {
	e.t.Helper()
	if _, err := feed.Number(context.Background(), e.s, e.acme); err != nil {
		e.t.Fatal(err)
	}
	evs, _, err := feed.After(context.Background(), e.s, e.acme, after, 1000)
	if err != nil {
		e.t.Fatal(err)
	}
	return evs
}

// Each source writes its events: a computer enrolled, an audit entry, a security event, an alert started and ended,
// a lost computer's step, a job's and an action's run ended, a report made, a computer removed.
func TestSources(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	now := time.Now()
	e.exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-01')`, e.pc, e.acme)
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := audit.Append(ctx, tx, audit.CompanyChain(e.acme), e.acme, "system", "test.event", map[string]any{"x": 1})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	// (the server's own chain isn't a company's)
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := audit.Append(ctx, tx, audit.ServerChain, "", "system", "test.event", nil)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.exec(`INSERT INTO security_events (company_id, computer_id, computer_name, kind, at, log, event_id, record, fields, received_at)
	        VALUES ($1, $2, 'OFFICE-01', 'usb', $3, 'System', 1006, 1, '{"device": "x"}', $3)`, e.acme, e.pc, now)
	var alert int64
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO alerts (company_id, computer_id, computer_name, kind, started_at) VALUES ($1, $2, 'OFFICE-01', 'offline', $3)
		                         RETURNING id`, e.acme, e.pc, now).Scan(&alert)
	}); err != nil {
		t.Fatal(err)
	}
	e.exec(`INSERT INTO alert_events (company_id, alert_id, ended, at) VALUES ($1, $2, false, $3)`, e.acme, alert, now)
	e.exec(`UPDATE alerts SET ended_at = $2 WHERE id = $1`, alert, now)
	e.exec(`INSERT INTO alert_events (company_id, alert_id, ended, at) VALUES ($1, $2, true, $3)`, e.acme, alert, now)
	e.exec(`UPDATE computers SET mark_step = 'locked', mark_step_at = $2, mark_step_detail = 'BitLocker' WHERE id = $1`, e.pc, now)
	e.exec(`INSERT INTO job_runs (company_id, job, computer_id, status, expires, script) VALUES ($1, 'j1', $2, 'waiting', $3, $4)`,
		e.acme, e.pc, now.Add(time.Hour), make([]byte, 32))
	e.exec(`UPDATE job_runs SET status = 'running', started_at = $1`, now) // not ended: no event
	e.exec(`UPDATE job_runs SET status = 'done', exit_code = 0, ended_at = $1, output = 'secret output'`, now)
	e.exec(`INSERT INTO action_runs (company_id, id, computer_id, action, params, requested_at, expires, status)
	        VALUES ($1, $2, $3, 'restart', '{}', $4, $4, 'waiting')`, e.acme, strings.Repeat("b", 32), e.pc, now)
	e.exec(`UPDATE action_runs SET status = 'failed', exit_code = 1, ended_at = $1`, now)
	e.exec(`INSERT INTO compliance_reports (company_id, month, made_at, lang, pdf, csv) VALUES ($1, '2026-11-01', $2, 'en', '', '')`, e.acme, now)
	e.exec(`DELETE FROM computers WHERE id = $1`, e.pc)

	evs := e.events(0)
	var got []string
	for i, ev := range evs {
		if ev.Seq != int64(i+1) {
			t.Fatalf("event %d numbered %d", i, ev.Seq)
		}
		got = append(got, ev.Type+"."+ev.Kind)
	}
	want := "computer.enrolled audit.test.event security.usb alert.started alert.ended computer.lost_step run.job run.action report.made computer.removed"
	if strings.Join(got, " ") != want {
		t.Fatalf("the events:\n%s\nwant\n%s", strings.Join(got, " "), want)
	}
	var data struct {
		Entry string `json:"entry"`
		Hash  string `json:"hash"`
		Seq   int64  `json:"seq"`
	}
	if err := json.Unmarshal(evs[1].Data, &data); err != nil || data.Seq != 1 || len(data.Hash) != 64 || !strings.Contains(data.Entry, `"action":"test.event"`) {
		t.Fatalf("the audit event: %s %v", evs[1].Data, err)
	}
	if strings.Contains(string(evs[6].Data), "secret output") || !strings.Contains(string(evs[6].Data), `"status": "done"`) &&
		!strings.Contains(string(evs[6].Data), `"status":"done"`) {
		t.Fatalf("a run's event has its status, not its output: %s", evs[6].Data)
	}
	// Read on from a number
	if more := e.events(9); len(more) != 1 || more[0].Kind != "removed" {
		t.Fatalf("after 9: %+v", more)
	}
}

// A company's numbers follow the commits: an event added first but committed after another gets the later number,
// so a reader on from the last one it got never skips it. A part rolled back takes its events along.
func TestNumbering(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	add := func(tx pgx.Tx, kind string) {
		t.Helper()
		if _, err := tx.Exec(ctx, `SELECT wm_event($1, 'report', $2, '{}')`, e.acme, kind); err != nil {
			t.Fatal(err)
		}
	}
	slow, err := e.s.Pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer slow.Rollback(ctx)
	if err := store.SetWho(ctx, slow, store.System); err != nil {
		t.Fatal(err)
	}
	add(slow, "first-added")
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error { add(tx, "first-committed"); return nil }); err != nil {
		t.Fatal(err)
	}
	evs := e.events(0)
	if len(evs) != 1 || evs[0].Kind != "first-committed" || evs[0].Seq != 1 {
		t.Fatalf("before the slow commit: %+v", evs)
	}
	if err := slow.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if evs = e.events(1); len(evs) != 1 || evs[0].Kind != "first-added" || evs[0].Seq != 2 {
		t.Fatalf("after it: %+v", evs)
	}
	// A savepoint rolled back
	rollback := errors.New("rollback")
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		if err := pgx.BeginFunc(ctx, tx, func(sp pgx.Tx) error { add(sp, "rolled-back"); return rollback }); !errors.Is(err, rollback) {
			return err
		}
		add(tx, "kept")
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if evs = e.events(2); len(evs) != 1 || evs[0].Kind != "kept" {
		t.Fatalf("a savepoint rolled back: %+v", evs)
	}
	// Outside the server's own work, none
	if err := e.s.Tx(ctx, store.Who{}, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `SELECT wm_event($1, 'report', 'x', '{}')`, e.acme)
		return err
	}); err == nil {
		t.Fatal("an event written outside the server's own work")
	}

	// Kept a week: the older pruned, the first number kept said
	e.exec(`UPDATE company_events SET added = now() - interval '8 days' WHERE seq = 1`)
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		n, err := feed.Prune(ctx, tx, e.acme, time.Now().Add(-feed.Keep))
		if err == nil && n != 1 {
			t.Errorf("pruned %d", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if _, first, err := feed.After(ctx, e.s, e.acme, 0, 10); err != nil || first != 2 {
		t.Fatalf("the first kept: %d %v", first, err)
	}
	// What is pruned is a prefix of the numbers: an event added before the cut but committed (numbered) after one
	// added since goes with it, and none kept still tells the next number
	e.exec(`UPDATE company_events SET added = now() - interval '6 days' WHERE seq = 2`)
	e.exec(`UPDATE company_events SET added = now() - interval '8 days' WHERE seq = 3`)
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		n, err := feed.Prune(ctx, tx, e.acme, time.Now().Add(-feed.Keep))
		if err == nil && n != 2 {
			t.Errorf("pruned %d, want the prefix of 2", n)
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if evs, first, err := feed.After(ctx, e.s, e.acme, 0, 10); err != nil || len(evs) != 0 || first != 4 {
		t.Fatalf("none kept: %+v %d %v", evs, first, err)
	}
}

// Servers numbering side by side give each event one number, the numbers without a hole.
func TestNumberSideBySide(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	for i := range 200 {
		e.exec(`SELECT wm_event($1, 'report', $2, '{}')`, e.acme, fmt.Sprint("k", i))
	}
	errs := make(chan error, 3)
	for range 3 {
		go func() { _, err := feed.Number(ctx, e.s, e.acme); errs <- err }()
	}
	for range 3 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	evs, _, err := feed.After(ctx, e.s, e.acme, 0, 1000)
	if err != nil || len(evs) != 200 {
		t.Fatalf("%d events: %v", len(evs), err)
	}
	for i, ev := range evs {
		if ev.Seq != int64(i+1) {
			t.Fatalf("event %d numbered %d", i, ev.Seq)
		}
	}
}

// A lost computer's step is an event as the audit log has it: not each report of the same step within an hour; an
// audit entry with a NUL in its details is kept, its event too.
func TestStepsAndNUL(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	e.exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'OFFICE-01')`, e.pc, e.acme)
	at := time.Now()
	for i, d := range []time.Duration{0, 10 * time.Minute, 20 * time.Minute, 90 * time.Minute} {
		e.exec(`UPDATE computers SET mark_step = 'shutdown', mark_step_mark = '\x01', mark_step_at = $2, mark_step_detail = $3 WHERE id = $1`,
			e.pc, at.Add(d), fmt.Sprint("report ", i))
	}
	e.exec(`UPDATE computers SET mark_step = 'locked', mark_step_at = $2 WHERE id = $1`, e.pc, at.Add(95*time.Minute))
	var steps []string
	for _, ev := range e.events(0) {
		if ev.Kind == "lost_step" {
			steps = append(steps, string(ev.Data))
		}
	}
	// the first; not the reports 10 minutes after the one before; the one 70 minutes after it; another step
	if len(steps) != 3 || !strings.Contains(steps[0], `"mark": "01"`) && !strings.Contains(steps[0], `"mark":"01"`) {
		t.Fatalf("the steps' events: %v", steps)
	}
	if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error {
		_, err := audit.Append(ctx, tx, audit.CompanyChain(e.acme), e.acme, "system", "test.nul", map[string]any{"x": "a\x00b"})
		return err
	}); err != nil {
		t.Fatalf("an entry with a NUL: %v", err)
	}
	if evs := e.events(0); evs[len(evs)-1].Kind != "test.nul" {
		t.Fatalf("its event: %+v", evs[len(evs)-1])
	}
}

package statements

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/lechup/wmanager/library"
	"github.com/lechup/wmanager/server/internal/store"
	"github.com/lechup/wmanager/verify"
	"github.com/lechup/wmanager/verify/softkey"
)

func (e *env) job(by *softkey.Key, id, script string, computers ...string) verify.Signed {
	e.t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	raw, err := verify.Marshal(verify.Job{Format: 1, Type: "job", SignedAt: now, Company: e.chain.CompanyID(), ID: id,
		Computers: computers, Script: script, RunAs: "system", Secrets: []string{}, StartAfter: now,
		Expires: now.Add(24 * time.Hour), Limit: 600})
	if err != nil {
		e.t.Fatal(err)
	}
	s, err := by.SignStatement(raw, softkey.Options{})
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *env) stop(by *softkey.Key, job string, computers ...string) verify.Signed {
	e.t.Helper()
	raw, _ := verify.Marshal(verify.Stop{Format: 1, Type: "stop", SignedAt: time.Now().UTC().Truncate(time.Second),
		Company: e.chain.CompanyID(), Job: job, Computers: computers})
	s, err := by.SignStatement(raw, softkey.Options{})
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func TestJobs(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	script := []byte("Restart-Service Spooler\n")
	h, _ := PutFile(ctx, e.s, e.admin, e.company, script)
	sh := hex.EncodeToString(h[:])
	pc := func(n string) string { x := sha256.Sum256([]byte(n)); return hex.EncodeToString(x[:]) }
	id := strings.Repeat("1a", 16)
	draft, _ := SaveDraft(ctx, e.s, e.admin, e.company, "job", []byte(`{}`))

	other, _ := softkey.New(verify.ES256)
	for name, c := range map[string]struct {
		signed  verify.Signed
		account string
		want    error
	}{
		"a key not in the list": {e.job(other, id, sh, pc("a")), e.admin, verify.ErrSignature},
		"a script not here":     {e.job(e.key, id, strings.Repeat("ee", 32), pc("a")), e.admin, ErrMissing},
		"a person":              {e.job(e.key, id, sh, pc("a")), e.person, ErrNotAdmin},
		"another's company":     {e.job(e.key, id, sh, pc("a")), e.outside, ErrNotMember},
		"a state as a job":      {e.state(e.key, 1, server, nil, nil), e.admin, verify.ErrStatement},
	} {
		if err := SubmitJob(ctx, e.s, c.account, e.company, c.signed, ""); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if err := SubmitJob(ctx, e.s, e.admin, e.company, e.job(e.key, id, sh, pc("a"), pc("b")), draft); err != nil {
		t.Fatal(err)
	}
	if ds, _ := Drafts(ctx, e.s, e.admin, e.company); len(ds) != 0 {
		t.Fatal("the job's draft still waits")
	}
	if err := SubmitJob(ctx, e.s, e.admin, e.company, e.job(e.key, id, sh, pc("c")), ""); !errors.Is(err, ErrJobTaken) {
		t.Fatalf("the same id again: %v", err)
	}
	js, err := Jobs(ctx, e.s, e.person, e.company)
	if err != nil || len(js) != 1 {
		t.Fatalf("Jobs: %d %v", len(js), err)
	}
	if _, err := Jobs(ctx, e.s, e.outside, e.company); !errors.Is(err, ErrNotMember) {
		t.Fatalf("another company's jobs: %v", err)
	}

	for name, c := range map[string]struct {
		signed verify.Signed
		want   error
	}{
		"no such job":                {e.stop(e.key, strings.Repeat("2b", 16), pc("a")), ErrNoJob},
		"a computer the job doesn't": {e.stop(e.key, id, pc("c")), ErrNoJob},
		"a key not in the list":      {e.stop(other, id, pc("a")), verify.ErrSignature},
	} {
		if err := SubmitStop(ctx, e.s, e.admin, e.company, c.signed, ""); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if err := SubmitStop(ctx, e.s, e.admin, e.company, e.stop(e.key, id, pc("a")), ""); err != nil {
		t.Fatal(err)
	}
	// A second stop of the same job, for the other computer; the same stop twice.
	second := e.stop(e.key, id, pc("b"))
	if err := SubmitStop(ctx, e.s, e.admin, e.company, second, ""); err != nil {
		t.Fatal(err)
	}
	if err := SubmitStop(ctx, e.s, e.admin, e.company, second, ""); !errors.Is(err, ErrSame) {
		t.Fatalf("the same stop twice: %v", err)
	}
	if j, err := Job(ctx, e.s, e.person, e.company, id); err != nil || j.Key != e.key.ID() {
		t.Fatalf("Job: %v", err)
	}
	if _, err := Job(ctx, e.s, e.person, e.company, strings.Repeat("9c", 16)); !errors.Is(err, ErrNoJob) {
		t.Fatalf("no such job: %v", err)
	}
	if _, err := Job(ctx, e.s, e.outside, e.company, id); !errors.Is(err, ErrNotMember) {
		t.Fatalf("another company's job: %v", err)
	}
}

// A job naming a library item (v1.3, 31a): its script the item's text word for word, its values as the script's rules
// say, for computers whose agents take it (verify.JobValuesLevel).
func TestJobItem(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	exec := func(sql string, args ...any) {
		t.Helper()
		if err := e.s.Tx(ctx, store.System, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, sql, args...); return err }); err != nil {
			t.Fatal(err)
		}
	}
	pc := strings.Repeat("a", 64)
	exec(`INSERT INTO computers (id, company_id, public_key, name) VALUES ($1, $2, '\x00', 'PC')`, pc, e.company)
	it, ok := library.Find("bitlocker-new-key")
	if !ok {
		t.Fatal("no bitlocker-new-key")
	}
	h, _ := PutFile(ctx, e.s, e.admin, e.company, it.Text)
	other, _ := PutFile(ctx, e.s, e.admin, e.company, []byte("Write-Output 1\n"))
	n := 0
	job := func(script [32]byte, item string, values map[string]string, more ...string) verify.Signed {
		t.Helper()
		n++
		now := time.Now().UTC().Truncate(time.Second)
		raw, err := verify.Marshal(verify.Job{Format: 1, Type: "job", SignedAt: now, Company: e.chain.CompanyID(),
			ID: fmt.Sprintf("%032x", n), Computers: append([]string{pc}, more...), Script: hex.EncodeToString(script[:]), RunAs: "system",
			Secrets: []string{}, StartAfter: now, Expires: now.Add(time.Hour), Limit: 600, Item: item, Values: values})
		if err != nil {
			t.Fatal(err)
		}
		s, err := e.key.SignStatement(raw, softkey.Options{})
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	// The computer's agent of v1.2 (its level 1 until it tells another): refused
	if err := SubmitJob(ctx, e.s, e.admin, e.company, job(h, "bitlocker-new-key", nil), ""); !errors.Is(err, ErrJobLevel) {
		t.Fatalf("for an old agent: %v", err)
	}
	exec(`UPDATE computers SET state_level = $1`, verify.JobValuesLevel)
	for name, c := range map[string]struct {
		signed verify.Signed
		want   error
	}{
		"another script":         {job(other, "bitlocker-new-key", nil), ErrNotItem},
		"no such item":           {job(h, "no-such-item", nil), ErrNotItem},
		"values it doesn't take": {job(h, "bitlocker-new-key", map[string]string{"account": "x"}), verify.ErrStatement},
		// a computer the server doesn't know (never enrolled, or removed): none to say it takes the level
		"a computer not known": {job(h, "bitlocker-new-key", nil, strings.Repeat("b", 64)), ErrJobLevel},
	} {
		if err := SubmitJob(ctx, e.s, e.admin, e.company, c.signed, ""); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	if err := SubmitJob(ctx, e.s, e.admin, e.company, job(h, "bitlocker-new-key", nil), ""); err != nil {
		t.Fatalf("the item's job: %v", err)
	}
	// A plain job of a script with rules: refused without its values
	rules, _ := PutFile(ctx, e.s, e.admin, e.company, []byte("# wmanager-job-value: account ^[a-z]+$\nWrite-Output 1\n"))
	if err := SubmitJob(ctx, e.s, e.admin, e.company, job(rules, "", nil), ""); !errors.Is(err, verify.ErrStatement) {
		t.Fatalf("a script with rules, no values: %v", err)
	}
}

package verify_test

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/lechup/wmanager/verify"
)

// A person's job counts only with the right "jobs", for computers all in the person's units (as the state gives the
// computers their groups), with secrets the state grants the person; a person's stop only of their own job.
func TestPersonRights(t *testing.T) {
	c := newCompany(t)
	ch, err := verify.VerifyChain(c.fingerprint(), c.lists)
	if err != nil {
		t.Fatal(err)
	}
	office, finance, unlisted := strings.Repeat("cd", 32), strings.Repeat("ce", 32), strings.Repeat("cf", 32)
	bob, ewa := newKey(t, verify.ES256), newKey(t, verify.ES256)
	st := state(t, c, 1)
	st.Computers = append(st.Computers, verify.Computer{ID: finance, Name: "FIN-01", Groups: []string{"finance"}})
	st.Secrets["Ledger"] = strings.Repeat("24", 32)
	st.People = []verify.Person{
		{Name: "Bob", Keys: []verify.Key{bob.ListKey()}, Groups: []string{"OFFICE"}, Computers: []string{}, Rights: []string{"jobs"},
			Secrets: []string{"WifiOffice"}},
		{Name: "Ewa", Keys: []verify.Key{ewa.ListKey()}, Groups: []string{}, Computers: []string{finance}, Rights: []string{"screen"},
			Secrets: []string{}},
	}
	job := func(computers []string, secrets ...string) verify.Job {
		if secrets == nil {
			secrets = []string{}
		}
		return verify.Job{Format: 1, Type: "job", SignedAt: now, Company: c.id(), ID: nonce(), Computers: computers,
			Script: strings.Repeat("ef", 32), RunAs: "system", Secrets: secrets, StartAfter: now, Expires: now.Add(time.Hour), Limit: 600}
	}
	// Bob's on his group (regardless of case), with his secret
	j, signer, err := ch.VerifyJobFor(sign(t, bob, marshal(t, job([]string{office}, "WifiOffice"))), &st)
	if err != nil || signer.Person == nil || signer.Name != "Bob" || j.Script == "" {
		t.Fatalf("Bob's job: %v %+v", err, signer)
	}
	// An administrator's anywhere
	if _, signer, err := ch.VerifyJobFor(sign(t, c.anna, marshal(t, job([]string{finance, unlisted}, "Ledger"))), &st); err != nil || signer.Person != nil {
		t.Fatalf("Anna's job: %v %+v", err, signer)
	}
	for name, s := range map[string]verify.Signed{
		"a computer not in his units":       sign(t, bob, marshal(t, job([]string{office, finance}))),
		"a computer the state doesn't list": sign(t, bob, marshal(t, job([]string{unlisted}))),
		"a secret not granted him":          sign(t, bob, marshal(t, job([]string{office}, "Ledger"))),
	} {
		if _, _, err := ch.VerifyJobFor(s, &st); !errors.Is(err, verify.ErrStatement) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Ewa has no right "jobs": her key signs no job, even for her own computer
	if _, _, err := ch.VerifyJobFor(sign(t, ewa, marshal(t, job([]string{finance}))), &st); !errors.Is(err, verify.ErrSignature) {
		t.Errorf("a job of someone without the right: %v", err)
	}
	// A computer unlisted is in a person's units by default_new's groups only
	st.DefaultNew = []string{"office"}
	if _, _, err := ch.VerifyJobFor(sign(t, bob, marshal(t, job([]string{unlisted}))), &st); err != nil {
		t.Errorf("a computer not listed, of default_new's group: %v", err)
	}
	// Stops: Bob only of his own jobs, Anna of any
	stop := verify.Stop{Format: 1, Type: "stop", SignedAt: now, Company: c.id(), Job: nonce(), Computers: []string{office}}
	_, byBob, err := ch.VerifyStopFor(sign(t, bob, marshal(t, stop)), &st)
	if err != nil {
		t.Fatal(err)
	}
	_, byAnna, err := ch.VerifyStopFor(sign(t, c.anna, marshal(t, stop)), &st)
	if err != nil {
		t.Fatal(err)
	}
	if !verify.MayStop(byBob, "Bob") || verify.MayStop(byBob, "Anna") || !verify.MayStop(byAnna, "Bob") {
		t.Fatal("who may stop what")
	}
	if _, _, err := ch.VerifyStopFor(sign(t, ewa, marshal(t, stop)), &st); !errors.Is(err, verify.ErrSignature) {
		t.Errorf("a stop of someone without the right: %v", err)
	}
}

//go:build !windows

package main

// Trial F3's CTAP2 tried on the host first, with the key on its hidraw device (`wm2fa fido-try /dev/hidrawN`):
// a credential made, then asked for an assertion, nothing kept, before the same code runs in the machine's service.

import (
	"errors"
	"fmt"
	"os"
	"time"
)

type rawHID struct{ f *os.File }

func (r *rawHID) writeReport(p []byte) error {
	_, err := r.f.Write(append([]byte{0}, p...)) // report id 0
	return err
}

func (r *rawHID) readReport(wait time.Duration) ([]byte, error) {
	if wait <= 0 {
		return nil, errTimeout
	}
	if err := r.f.SetReadDeadline(time.Now().Add(wait)); err != nil {
		return nil, err
	}
	b := make([]byte, ctapReport)
	n, err := r.f.Read(b)
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return nil, errTimeout
	}
	return b[:n], err
}

func fidoTry(path string) {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		fmt.Fprintln(os.Stderr, "wm2fa:", err)
		os.Exit(1)
	}
	defer f.Close()
	d, err := ctapOpen(&rawHID{f})
	if err != nil {
		fmt.Fprintln(os.Stderr, "wm2fa:", err)
		os.Exit(1)
	}
	step := func(n int, what string) {
		fmt.Printf("STEP %d: %s\n", n, what)
		os.Stdout.Sync()
	}
	fmt.Printf("channel % x; %s\n", d.cid, d.info)
	step(1, "touch the key with the enrolled finger to make a credential (a minute, maybe twice)")
	t0 := time.Now()
	c, err := d.makeCredential(fidoRP, []byte("S-1-5-21-0-0-0-1001"), "fido-try", time.Minute)
	fmt.Println("how:", d.info)
	if err != nil {
		fmt.Fprintln(os.Stderr, "wm2fa: make:", err)
		os.Exit(1)
	}
	fmt.Printf("made in %d ms: id %d bytes, AAGUID %x, attestation %q, counter %d\n",
		time.Since(t0).Milliseconds(), len(c.id), c.aaguid, c.format, c.count)
	try := func(n int, what string, uv bool, id []byte, wait time.Duration) {
		step(n, what)
		t0 := time.Now()
		cnt, flags, err := d.assert(fidoRP, id, c.pub, uv, wait)
		fmt.Printf("  -> counter %d, flags %02x, %v, %d ms\n", cnt, flags, err, time.Since(t0).Milliseconds())
		time.Sleep(3 * time.Second)
	}
	u2f := func(n int, what string, id []byte, wait time.Duration) {
		step(n, what)
		t0 := time.Now()
		cnt, flags, err := d.u2fAuthenticate(fidoRP, id, c.pub, wait)
		fmt.Printf("  -> counter %d, flags %02x, %v, %d ms\n", cnt, flags, err, time.Since(t0).Milliseconds())
		time.Sleep(3 * time.Second)
	}
	if os.Getenv("WM_FIDO_U2F_ONLY") != "" {
		u2f(2, "U2F: touch with the ENROLLED finger (45 s)", c.id, 45*time.Second)
		u2f(3, "U2F: touch with a finger NOT enrolled (45 s)", c.id, 45*time.Second)
		time.Sleep(12 * time.Second) // a touch kept by the key for a while would pass the next step
		u2f(4, "U2F: do NOT touch (10 s)", c.id, 10*time.Second)
		u2f(5, "U2F: another credential's id: touch if it blinks (20 s)", make([]byte, 96), 20*time.Second)
		u2f(6, "U2F: touch once more, the counter (45 s)", c.id, 45*time.Second)
		step(7, "done")
		return
	}
	try(2, "presence: touch with the ENROLLED finger (45 s)", false, c.id, 45*time.Second)
	try(3, "presence: touch with a finger NOT enrolled (45 s)", false, c.id, 45*time.Second)
	try(4, "do NOT touch (10 s)", false, c.id, 10*time.Second)
	try(5, "another credential's id: touch if it blinks (20 s)", false, make([]byte, 64), 20*time.Second)
	try(6, "fingerprint: touch with the ENROLLED finger (45 s)", true, c.id, 45*time.Second)
	try(7, "fingerprint: touch with a finger NOT enrolled (45 s)", true, c.id, 45*time.Second)
	step(8, "done")
}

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
	fmt.Printf("channel % x; touch the key to make a credential (a minute)\n", d.cid)
	t0 := time.Now()
	c, err := d.makeCredential(fidoRP, []byte("S-1-5-21-0-0-0-1001"), "fido-try", time.Minute)
	if err != nil {
		fmt.Fprintln(os.Stderr, "wm2fa: make:", err)
		os.Exit(1)
	}
	fmt.Printf("made in %d ms: id %d bytes, AAGUID %x, attestation %q, counter %d\n",
		time.Since(t0).Milliseconds(), len(c.id), c.aaguid, c.format, c.count)
	fmt.Println("touch the key again for an assertion (30 s)")
	t0 = time.Now()
	n, err := d.getAssertion(fidoRP, c.id, c.pub, 30*time.Second)
	fmt.Printf("assertion: counter %d, %v, %d ms\n", n, err, time.Since(t0).Milliseconds())
	fmt.Println("now do NOT touch it (10 s)")
	t0 = time.Now()
	_, err = d.getAssertion(fidoRP, c.id, c.pub, 10*time.Second)
	fmt.Printf("untouched: %v, %d ms\n", err, time.Since(t0).Milliseconds())
	t0 = time.Now()
	_, err = d.getAssertion(fidoRP, make([]byte, 64), c.pub, 10*time.Second)
	fmt.Printf("another credential's id: %v, %d ms\n", err, time.Since(t0).Milliseconds())
}

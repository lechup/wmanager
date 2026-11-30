// Command checkrelease checks a signed release in a folder as the agent and wmanager-sign will (verify.VerifyRelease):
// SHA256SUMS signed by the key of release-certificate.cer (SHA256SUMS.sig), and every file it names there and whole.
// tools/sign-release.sh runs it before it publishes anything.
//
//	go run ./tools/checkrelease <folder>
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/lechup/wmanager/verify"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: checkrelease <folder>")
		os.Exit(2)
	}
	if err := check(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, "checkrelease:", err)
		os.Exit(1)
	}
}

func check(dir string) error {
	read := func(name string) ([]byte, error) { return os.ReadFile(filepath.Join(dir, name)) }
	sums, err := read("SHA256SUMS")
	if err != nil {
		return err
	}
	sig, err := read("SHA256SUMS.sig")
	if err != nil {
		return err
	}
	cert, err := read("release-certificate.cer")
	if err != nil {
		return err
	}
	files, err := verify.VerifyRelease(sums, sig, cert)
	if err != nil {
		return err
	}
	if files["release-certificate.cer"] != verify.CertHash(cert) {
		return fmt.Errorf("SHA256SUMS doesn't name release-certificate.cer as it is")
	}
	names := make([]string, 0, len(files))
	for name, want := range files {
		f, err := os.Open(filepath.Join(dir, name))
		if err != nil {
			return err
		}
		h := sha256.New()
		_, err = io.Copy(h, f)
		f.Close()
		if err != nil {
			return err
		}
		if hex.EncodeToString(h.Sum(nil)) != want {
			return fmt.Errorf("%s isn't as SHA256SUMS names it", name)
		}
		names = append(names, name)
	}
	slices.Sort(names)
	fmt.Printf("checkrelease: SHA256SUMS signed by the release certificate %s; %d files whole: %v\n", verify.CertHash(cert), len(names), names)
	return nil
}

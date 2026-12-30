//go:build !windows

package main

// Trial F8's test CA on the host: `wm2fa ca-new <dir>`, `wm2fa ca-issue <dir> <card's public key blob> <UPN>
// <serial> <from days> <to days> <out>` and `wm2fa ca-crl <dir> <number> <next update in hours> <out> [serial...]`.
// The CA's key stays in <dir> (0600), a throwaway one for the trial.

import (
	"crypto"
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func caMain(args []string) bool {
	switch {
	case len(args) == 2 && args[0] == "ca-new":
		key, der, err := newCA("wmanager trial CA", time.Now())
		must(err)
		k, err := x509.MarshalPKCS8PrivateKey(key)
		must(err)
		must(os.MkdirAll(args[1], 0o700))
		must(os.WriteFile(filepath.Join(args[1], "ca.key"), k, 0o600))
		must(os.WriteFile(filepath.Join(args[1], "ca.der"), der, 0o644))
		fmt.Println("a CA made in", args[1])
	case len(args) == 8 && args[0] == "ca-issue":
		ca, key := loadCA(args[1])
		blob, err := os.ReadFile(args[2])
		must(err)
		pub, err := rsaFromBlob(blob)
		must(err)
		serial, from, to := atoi(args[4]), atoi(args[5]), atoi(args[6])
		now := time.Now()
		der, err := issueCard(ca, key, pub, args[3], serial, now.Add(time.Duration(from)*24*time.Hour),
			now.Add(time.Duration(to)*24*time.Hour))
		must(err)
		must(os.WriteFile(args[7], der, 0o644))
		fmt.Printf("a certificate for %s, serial %d, issued (%d bytes)\n", args[3], serial, len(der))
	case len(args) >= 5 && args[0] == "ca-crl":
		ca, key := loadCA(args[1])
		var revoked []int64
		for _, s := range args[5:] {
			revoked = append(revoked, atoi(s))
		}
		der, err := makeCRL(ca, key, atoi(args[2]), time.Now().Add(time.Duration(atoi(args[3]))*time.Hour), revoked...)
		must(err)
		must(os.WriteFile(args[4], der, 0o644))
		fmt.Printf("a revocation list, %d revoked\n", len(revoked))
	default:
		return false
	}
	return true
}

func loadCA(dir string) ([]byte, crypto.Signer) {
	der, err := os.ReadFile(filepath.Join(dir, "ca.der"))
	must(err)
	k, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	must(err)
	key, err := x509.ParsePKCS8PrivateKey(k)
	must(err)
	return der, key.(crypto.Signer)
}

func atoi(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	must(err)
	return n
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "wm2fa:", err)
		os.Exit(1)
	}
}

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"testing"
	"time"
)

func TestCardCertificate(t *testing.T) {
	now := time.Now()
	caKey, caDER, err := newCA("wmanager trial CA", now)
	if err != nil {
		t.Fatal(err)
	}
	otherKey, otherDER, err := newCA("another CA", now)
	if err != nil {
		t.Fatal(err)
	}
	card, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mk := func(caDER []byte, upn string, serial int64, from, to time.Duration, other bool) *x509.Certificate {
		t.Helper()
		k := caKey
		if other {
			k = otherKey
		}
		der, err := issueCard(caDER, k, &card.PublicKey, upn, serial, now.Add(from), now.Add(to))
		if err != nil {
			t.Fatal(err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	crl := func(key bool, next time.Duration, revoked ...int64) []byte {
		t.Helper()
		ca, k := caDER, caKey
		if key {
			ca, k = otherDER, otherKey
		}
		der, err := makeCRL(ca, k, 1, now.Add(next), revoked...)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	trust := func(crlDER []byte) *cardTrust {
		t.Helper()
		tr, err := parseTrust(caDER, crlDER)
		if err != nil {
			t.Fatal(err)
		}
		return tr
	}
	day := 24 * time.Hour
	good := mk(caDER, "emp1@company.test", 10, -day, 365*day, false)
	if got := upns(good); len(got) != 1 || got[0] != "emp1@company.test" {
		t.Fatalf("the UPN read back: %v", got)
	}
	cases := []struct {
		name string
		cert *x509.Certificate
		crl  []byte
		upn  string
		want string
	}{
		{"good", good, crl(false, 7*day), "EMP1@company.test", ""},
		{"revoked", good, crl(false, 7*day, 3, 10), "emp1@company.test", "cert-revoked"},
		{"another's", good, crl(false, 7*day), "emp2@company.test", "cert-other-account"},
		{"expired", mk(caDER, "emp1@company.test", 11, -2*day, -day, false), crl(false, 7*day), "emp1@company.test",
			"cert-expired"},
		{"another CA", mk(otherDER, "emp1@company.test", 12, -day, day, true), crl(false, 7*day), "emp1@company.test",
			"cert-other-ca"},
		{"list out of date", good, crl(false, -time.Hour), "emp1@company.test", "crl-old"},
		{"list of another CA", good, crl(true, 7*day), "emp1@company.test", "crl-bad"},
	}
	for _, c := range cases {
		if got := checkCardCert(c.cert, trust(c.crl), c.upn, now); got != c.want {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
	}
	if _, err := parseTrust(good.Raw, crl(false, day)); err == nil {
		t.Error("a card's certificate taken as the CA")
	}
}

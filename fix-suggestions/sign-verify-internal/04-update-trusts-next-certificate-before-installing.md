# `wmanager-sign update` switches to the next release certificate before the release that names it is installed

- Severity: minor
- Confidence: confirmed (by reading)
- Where: sign/internal/app/update.go:131-141 (the trust file written), :123-125 (the check that then fails), :143-182 (the steps that can still fail)

## What is wrong

A release signed with the old key may name the next certificate. `update` writes it to the trust file as soon as
the sums are read, before the program is fetched, checked and put in place:

```go
if want != trusted {
    if err := os.WriteFile(filepath.Join(a.Home.Dir, trustFile), []byte(want+"\n"), 0o600); err != nil { ... }
    a.say("update.nextcert", latest.Tag, want)
}
want, ok := sums[program]        // may fail: err.noprogram
...
prog, err := a.getRelease(ctx, base+program, 128<<20)   // may fail: network
...
if err := os.Rename(exe, old); err != nil { ... }        // may fail: permissions
```

From the next run `trustedRelease()` returns the new certificate only, and the same release is refused at
`if verify.CertHash(got["release-certificate.cer"]) != trusted` (it is signed with the old one).

The file is also written with `os.WriteFile` (not whole-or-nothing as `home.write` does): a write cut short leaves
a file whose trimmed length isn't 64, and `trustedRelease` silently falls back to the compiled-in certificate,
the one the release said to leave. And `trustedRelease` takes any 64 characters, not only lower-case hex.

## How it fails

Release v2.4.0 (signed with key A) names certificate B. An administrator runs `wmanager-sign update`; the trust
file is written; the 20 MB download of `wmanager-sign.exe` times out (or the folder of the program isn't writable).
Running `update` again says the newest release's certificate isn't the trusted one. The administrator stays on the
old program, without the fixes of v2.4.0, until a release signed with B exists; nothing tells them why.

## How to fix

In `update`: remember the next certificate, finish the update, then switch.

- Move the trust file's write after the final `os.Rename(next, exe)` (and after the "already current" return: a
  program already at this release switches too).
- Write it with the home's whole-or-nothing writer (export a `Home.SetTrustedRelease(hash string) error` in
  sign/internal/home that uses `write`), and check the value read back in `trustedRelease` with the `hex64`
  pattern.

## How to test

In sign/internal/app/update_test.go: a release that names a next certificate, with the program's download failing
(the test server answers 500 for it): `update` fails, the trust file doesn't exist, and a second `update` against a
working server installs the release and then writes the trust file. A trust file holding 64 characters that aren't
hex is ignored.

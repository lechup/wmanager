# `wmanager-sign update` takes any release signed with the trusted certificate, an older one too, under any tag

- Severity: important
- Confidence: confirmed (by reading; dormant until `ReleaseCert` is set, since update refuses with no trust)
- Where: sign/internal/app/update.go:93-184 (`update`), tools/sign-release.sh:42,127 (what SHA256SUMS names)

## What is wrong

`update` asks GitHub's API which release is the newest, fetches `SHA256SUMS`, `SHA256SUMS.sig` and
`release-certificate.cer` under that tag, checks the signature, and installs the program the sums name:

```go
if err := json.Unmarshal(b, &latest); err != nil || !releaseTag.MatchString(latest.Tag) { ... }
base := a.releasesURL() + "/" + url.PathEscape(latest.Tag) + "/"
...
sums, err := verify.VerifyRelease(got["SHA256SUMS"], got["SHA256SUMS.sig"], got["release-certificate.cer"])
...
want, ok := sums[program]            // "wmanager-sign.exe" / "wmanager-sign-linux-amd64"
...
if h := sha256.Sum256(have); hex.EncodeToString(h[:]) == want { a.say("update.current", latest.Tag); return nil }
```

Two things are missing:

1. Nothing ties the signed `SHA256SUMS` to `latest.Tag`. The signature is over the sums only, and the program's
   name in them carries no version. The sums of release v2.0.0, served under the tag v2.3.1, check.
2. Nothing says the release is newer than the running program. `update` installs whatever differs from the running
   file. wmanager-sign has no version of its own compiled in and keeps none in its folder.

The release key exists so that GitHub (the account, a token of its CI, the CDN) need not be trusted for what
wmanager-sign runs. With these two gaps GitHub is still trusted for *which* signed program runs: every release ever
signed with the trusted certificate stays installable for ever.

## How it fails

v2.0.0's wmanager-sign has a fault in what it shows before signing (the kind of fault a later release fixes).
Someone who controls the GitHub repository's releases (not the release key) re-uploads v2.0.0's `SHA256SUMS`,
`SHA256SUMS.sig`, certificate and `wmanager-sign.exe` as the assets of the newest tag (or marks v2.0.0 as latest).
Every administrator who runs `wmanager-sign update` gets "updated to release v2.3.1, checked against its signed
SHA256SUMS" and now runs the faulty v2.0.0, by which the attacker's draft is signed.

## How to fix

In `update`:

- Bind the sums to the tag: require the payload's ZIP of that tag in them, which every release names
  (`tools/sign-release.sh`: `files=("wmanager-$tag.zip" ...)`):

```go
if _, ok := sums["wmanager-"+latest.Tag+".zip"]; !ok {
    return a.fail("err.update", "its SHA256SUMS is not that of release "+latest.Tag)
}
```

- Refuse to go back: keep the newest release installed in the folder (e.g. `Home.Dir/release-installed`, written
  after the rename) and, better, compile the program's own tag in (`-ldflags "-X …/app.Version=$tag"` in
  tools/build-release.sh, which keeps the build reproducible); compare as versions (major, minor, patch as
  numbers, a `-suffix` before none) and refuse `latest.Tag` lower than either, with a message naming both. An
  explicit flag (`update -older`) may allow it for the rare wanted case.
- Say "current" only when the tag is the one known as installed, not merely when the file's hash is in the sums.

## How to test

In sign/internal/app/update_test.go (the test server stands for GitHub, `TrustedRelease`/`Exe` set):
(a) the API names v2.3.1, the assets under it are v2.0.0's valid signed set (its sums name `wmanager-v2.0.0.zip`):
`update` fails and `Exe` is unchanged; (b) the program is v2.3.1 (installed mark or `Version`), the API names a
correctly signed v2.0.0: `update` refuses to go back; (c) a correctly signed newer release still installs.

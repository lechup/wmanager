# serverRelease gives the hash of release-certificate.cer even when the file is not a certificate

- Severity: minor
- Confidence: confirmed
- Where: server/internal/web/version.go:61-82 (serverRelease); used by state.go draftDefaults and version.go setRelease ("use=server")

## What is wrong
```go
if raw, err := os.ReadFile(filepath.Join(s.AgentDir, "release-certificate.cer")); err == nil && len(raw) < 64<<10 {
    if b, _ := pem.Decode(raw); b != nil && b.Type == "CERTIFICATE" {
        raw = b.Bytes
    }
    h := sha256.Sum256(raw)
    info.Release = hex.EncodeToString(h[:])
    if c, err := x509.ParseCertificate(raw); err == nil {
        info.Subject, info.Until = c.Subject.String(), c.NotAfter
    }
}
```

`info.Release` is set from whatever bytes the file holds; only the subject and the end date depend on the bytes being
a certificate. The panel's own upload (`certificateOf`, same file) refuses bytes that `x509.ParseCertificate` does
not read; the server's own file is not held to the same rule.

## How it fails
`WMANAGER_AGENT_DIR/release-certificate.cer` is empty or not a certificate (a download cut short, an HTML error page
saved under that name, a PEM file with a second block or text before the block that `pem.Decode` skips differently
than the operator expects). `serverRelease().Release` is then e.g. `e3b0c442...` (SHA-256 of nothing). Every new
company's first draft takes it as its release (`draftDefaults`), and "Use the server's release" on the version page
sets it on existing drafts (the check there is only `srv.Release != ""`). The state is signed with a release hash no
certificate has, so the agents accept no release for it: the computers silently take no updates, and nothing in the
server's log or on the page says the file was bad (the page shows a fingerprint with an empty subject).

## How to fix
Set `info.Release` only when `x509.ParseCertificate(raw)` succeeds; otherwise leave it `""` (the callers already
handle "the server has none") and log a warning once at start (`serve` can call `panel.serverRelease()` and
`log.Warn("WMANAGER_AGENT_DIR: release-certificate.cer is not a certificate")`). Refuse trailing data after the PEM
block as well (`rest` of `pem.Decode` must be only white space).

## How to test
Unit test of `serverRelease` with a temp `AgentDir`: (a) an empty file, (b) a text file, (c) a valid DER
certificate, (d) the same in PEM. Assert `Release == ""` for (a) and (b), and the certificate's SHA-256 for (c) and
(d), equal to each other. A web test: with a bad file, `POST /c/{company}/state/version/release` with `use=server`
answers "version.noserver" and the draft is unchanged.

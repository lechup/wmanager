# Releases

A release is built by CI and signed by the maintainer, on their own computer, with the release key, which never goes
to GitHub (decided 2026-11-30): taking over the repository or CI isn't enough to publish a release that computers
would take. And a company's computers take a version only when one of its administrators signs a state that names it
(decided 2026-11-30): the release key alone reaches no computer either (see [Updates](architecture.md#updates)).

## The files

| File | What it is |
| --- | --- |
| `wmanager-<tag>.zip` | the repository at the tag, without `tests/` and `.github/`, plus a `VERSION` file: the payload |
| `install.ps1` | the installer the one-liner downloads (also in the ZIP) |
| `wmanager-agent.exe` | v1's agent, signed with Authenticode |
| `wmanager-sign.exe` | `wmanager-sign` for Windows (Windows' WebAuthn), signed with Authenticode |
| `wmanager-sign-linux-amd64` | `wmanager-sign` for Linux (libfido2) |
| `release-certificate.cer` | the release certificate (DER), which a company's state names by its SHA-256 |
| `SHA256SUMS` | the SHA-256 of every file above, as `sha256sum` writes it |
| `SHA256SUMS.sig` | `SHA256SUMS` signed with the release key |

`SHA256SUMS.sig` is a raw signature of the SHA-256 of `SHA256SUMS`, with the key of the release certificate, the one
that signs the exe files (decided 2026-11-30): ECDSA (ASN.1) or RSA (PKCS #1 v1.5), as `openssl dgst -sha256 -sign`
makes it. The agent and `wmanager-sign` check it with the certificate's public key (`verify.VerifyRelease`), the
certificate trusted for being the one a company's state names, not for who issued it. So it signs every file, the
ZIP and the Linux program too, which Authenticode can't.

## Building: the same bytes everywhere

`tools/build-release.sh <tag> <folder>` builds the files, unsigned, from the tag's own files (`git archive`). The
programs are built in the image `tools/release-image` names, pinned by its digest (Go, and for `wmanager-sign` on
Linux its C toolchain and libfido2), with no paths, build id or VCS stamp; the ZIP has the tagged commit's times and
fixed permissions and order. So CI's build and the maintainer's are the same, byte for byte, and the maintainer signs
only what they built themselves too. A new Go version is a new line in `tools/release-image`, in a pull request. CI
builds a release twice and compares on every change (`tests/ci/check-release.sh`).

## Releasing

1. After the changes are merged, tag `main` and push the tag:

   ```bash
   git tag v1.2.0 && git push origin v1.2.0
   ```

   The `release` workflow checks the tag is on `main`, builds the files and puts them, unsigned, in a **draft**
   release, with their sums in `unsigned.sha256`. A tag with a suffix, e.g. `v1.2.0-rc1`, becomes a pre-release,
   which "latest" skips.

2. On the maintainer's computer (git, docker, go, gh, osslsigncode, openssl):

   ```bash
   WMANAGER_RELEASE_CERT=~/wmanager-release/cert.pem WMANAGER_RELEASE_KEY=~/wmanager-release/key.pem \
       tools/sign-release.sh v1.2.0
   ```

   It downloads the draft's files, builds them again from the tag here and compares them byte for byte (nothing is
   signed when one differs: the build isn't reproducible, or CI built something else). Then it signs the programs
   with Authenticode, writes `release-certificate.cer`, `SHA256SUMS` and `SHA256SUMS.sig`, checks the result as the
   agent will (`tools/checkrelease`), uploads them, and publishes the release. The key's passphrase is asked once,
   never on a command line.

`tools/sign-release.sh <tag> <unsigned-folder> <output-folder>` signs files built with `tools/build-release.sh`
without GitHub, to look at a release first. `WMANAGER_RELEASE_TEST=1` signs with a self-signed test certificate made
for that release only, named "wmanager test release <tag> (not a publisher's)", which no company should trust (CI's
check, and trying things out).

## The release key

The certificate is the maintainer's choice (decided 2026-11-28): a self-signed one, or a bought OV or EV certificate,
whose key is in a file (PEM) here. A publicly trusted one makes Windows show the publisher's name; a self-signed one
makes Windows show an unknown publisher, which is safe only after `wmanager-sign check-installer`. A key on a token
(PKCS #11) or a signing service that only signs Authenticode would need `SHA256SUMS.sig` made another way, later.

A self-signed release certificate (ECDSA P-256, 10 years, code signing only, its key protected with a passphrase):

```bash
mkdir -m 700 ~/wmanager-release && cd ~/wmanager-release
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -days 3650 -keyout key.pem -out cert.pem \
    -subj "/CN=wmanager release" -addext "basicConstraints=critical,CA:FALSE" \
    -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=codeSigning"
openssl x509 -in cert.pem -outform DER | sha256sum     # its SHA-256: what a company's state names
```

**The release certificate's SHA-256** is published here and in the README, outside the releases, so the first
download of `wmanager-sign` can be checked by hand: none yet (the first release signed for good will name it). It is
compiled into `wmanager-sign` too (`ReleaseCert` in `sign/internal/app/update.go`, set in a pull request once the
key is made, decided 2026-12-01): `wmanager-sign update` takes only releases signed with it, and refuses until it is
set.

### A new release key

When the release key has to change (it expires, or is lost or leaked), the last release signed with the old key
names the new certificate: `WMANAGER_NEXT_RELEASE_CERT=<new cert.pem> tools/sign-release.sh <tag>` adds
`next-release-certificate.cer`, in `SHA256SUMS` signed with the old key. `wmanager-sign update` trusts the new one
from then on (and the old one's releases no more); the README and this page name the new SHA-256. The computers
follow when their administrators set the new certificate on the version's page and sign the next state (the panel's
releases are those signed with the certificate a state names). A leaked key can name a next one too: then the new
certificate is published here and in the README, and `wmanager-sign` is downloaded again by hand and checked.

The logs show the version (`wmanager v1.2.0 provisioning: ...`, also in Loki); a copy run from a git checkout has no
`VERSION` file and logs just `wmanager`.

**The agent's signature.** wmanager-server tags the release's signed `wmanager-agent.exe` for a company's installer
(the tag is outside the signature) and never signs one itself: a release key on a server would let a hacked server
sign a program of its own. The self-hosting kit fetches it (`./selfhosted.sh agent`, also run by `init`), checked
against `SHA256SUMS`.

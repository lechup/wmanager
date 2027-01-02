# Releases

A release is built by CI and signed by the maintainer, on their own computer, with the release key, which never goes
to GitHub (decided 2026-11-30): taking over the repository or CI isn't enough to publish a release that computers
would take. And a company's computers take a version only when one of its administrators signs a state that names it
(decided 2026-11-30): the release key alone reaches no computer either (see [Updates](architecture.md#updates)).

## The files

| File | What it is |
| --- | --- |
| `wmanager-<tag>.zip` | the payload: the repository at the tag but `tests/`, `.github/`, `server/`; plus `VERSION` |
| `wmanager-server-<tag>.zip` | the self-hosting kit's: the same with `server/`, which the kit builds the server from |
| `wmanager-agent.exe` | v1's agent, signed with Authenticode; it holds `wmanager-cp.dll`, the second factor's Credential Provider (v1.5, embedded: decided 2027-01-02) |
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
Linux its C toolchain), with libfido2-dev and the packages apt pulls in with it installed from the Debian snapshot
the same file names (`debian-snapshot=`, snapshot.debian.org, in the image's own suite: bookworm for
`golang:…-bookworm`), not from the live mirrors, which can move between CI's build and the maintainer's; no paths,
build id or VCS stamp; `wmanager-sign` gets the tag as its version
(`-X github.com/lechup/wmanager/sign/internal/app.Version=<tag>`: its `update` refuses a release older than the newest
installed), the tag being the one both builds are given; the two ZIPs have the tagged commit's times and fixed
permissions and order. So CI's build and the maintainer's are the same, byte for byte, and the maintainer signs only
what they built themselves too. The second factor's provider, `wmanager-cp.dll` (v1.5), is built first
(`tools/build-cp.sh`) in an image of its own the same file names (`cp-image=`, Debian's trixie by its digest: its
mingw-w64 has Windows' Credential Provider headers, bookworm's doesn't), with `g++-mingw-w64-x86-64-win32` from the
same snapshot (over HTTP: the image has no CA certificates; apt checks the snapshot's signed Release and each
package's hash, and `build-cp.sh` each suite's InRelease against its SHA-256 in `tools/release-image`, `cp-inrelease=`,
so no older Release Debian signed is served in its place), its SHA-256 printed; the agent, built with the tag `cpdll`, embeds it (decided 2027-01-02). CI
builds it the same way. A new Go version replaces the line in `tools/release-image` (with the server's
Dockerfile and the `toolchain` of go.mod), in a pull request. CI builds a release twice and compares on every change,
and checks that `wmanager-sign` holds its version (`tests/ci/check-release.sh`).

The snapshot is moved by hand: Dependabot doesn't read `tools/release-image` (its proposal of a new golang for
`server/Dockerfile` fails `tests/ci/check-pins.sh` until the file follows). With a new image, in the same pull
request, `debian-snapshot=` becomes a time after that image was built: its creation time (`docker image inspect -f
'{{.Created}}' <image>`, or the registry's config of it), rounded up to the next midnight, UTC, as
`YYYYMMDDT000000Z` (snapshot.debian.org serves the last snapshot before a time), and the provider's `cp-inrelease=`
lines the new snapshot's (`curl -fsSL https://snapshot.debian.org/archive/debian/<snapshot>/dists/trixie/InRelease |
sha256sum`, and the same for `trixie-updates` and `debian-security`'s `trixie-security`). A snapshot older than the image
could hold older packages than the image's, which apt won't take. Between new images it is moved alone to take
Debian's fixes of libfido2, OpenSSL and the like into `wmanager-sign-linux-amd64`, before a tag, never between a tag
and its signing. A tag rebuilds the same as long as the checkout's `tools/release-image` is the tag's, the snapshot
service keeping every snapshot; when it can't be reached the build stops (no fallback to the live mirrors).

## Releasing

0. Before tagging, the data shipped with the release brought up to date, through a pull request as any change: the
   makers of MAC address prefixes (`server/internal/oui/oui.txt`, v1.4), written from the IEEE's public lists by

   ```bash
   go run ./tools/oui
   ```

   (it refuses a list that looks cut or isn't one, or that lost more than 1 % of a length's prefixes against the
   file, keeping the file; `-force` writes the last); the texts of Edge's windows' titles in each of its languages
   (`agent/internal/activity/edge-titles.json`, v1.5), which the agent takes Edge's suffix off a page title with,
   read from the `Locales` folder of a current Edge for Windows (copied from a computer with it) by

   ```bash
   go run ./tools/edgetitles -edge <Edge's version> <the Locales folder>
   ```

   (it refuses a folder that isn't Edge's, a language whose texts lack their places, and a file losing a language,
   unless `-force`); and the Windows support table (`server/internal/compliance/windows.json`, v1.2), checked
   by hand against Microsoft's release information with its `checked` date.

1. After the changes are merged, tag `main` with a signed tag ([Signed tags](#signed-tags)) and push it:

   ```bash
   git tag -s -m v2.0.0 v2.0.0 && git push origin v2.0.0
   ```

   The `release` workflow checks the tag is on `main`, builds the files and puts them, unsigned, in a **draft**
   release, with their sums in `unsigned.sha256`. A tag with a suffix, e.g. `v2.0.0-rc1`, becomes a pre-release,
   which "latest" skips. The build runs in a job that can only read the repository (its checkout keeps no token);
   only the job that makes the draft can write, and it runs nothing of the tag's but the files built. The workflows'
   actions are named by their commit, not by a tag that could be moved; Dependabot proposes their updates, and those
   of the images and Go modules, as pull requests (`.github/dependabot.yml`): a week's minor and patch updates of
   each kind together, merged once CI passes; a major version alone, for the owner to decide; golang alone, as it
   needs `tools/release-image` moved with it.

2. On the maintainer's computer (git, docker, go, gh, osslsigncode, openssl, and ssh-keygen of OpenSSH 8.2 or
   later, for the tag's signature):

   ```bash
   WMANAGER_RELEASE_CERT=~/wmanager-release/cert.pem WMANAGER_RELEASE_KEY=~/wmanager-release/key.pem \
       tools/sign-release.sh v2.0.0
   ```

   It downloads the draft's files, builds them again from the tag here and compares them byte for byte (nothing is
   signed when one differs: the build isn't reproducible, or CI built something else). It builds only a tag signed
   by a key of `tools/release-tag-signers` (`git verify-tag`; it says which key signed it) on origin's `main` (the
   workflow's own check is in the tagged commit's `release.yml`, which whoever pushes a tag writes), takes `main`
   from origin only as a fast-forward of the one here, and says which commit it signs (its hash, subject, author and
   date): compare it with the one you tagged. Then it signs the programs with Authenticode, writes
   `release-certificate.cer`, `SHA256SUMS` and `SHA256SUMS.sig`, and checks the result as the agent will
   (`tools/checkrelease`). It uploads every file of the release from here, the ZIPs and the Linux
   program too (the draft's could have been replaced since they were compared, by anyone with the repository's
   token), deletes anything else in the draft, checks that the draft is exactly these files, and publishes it; then
   it downloads what the release offers and checks it again, byte for byte and as the agent will: a release that
   isn't the files signed here is made a draft again, to be looked at. The key's passphrase is asked once, never on
   a command line. The draft is origin's GitHub repository's (`WMANAGER_RELEASE_REPO=owner/name` names another),
   wherever the script is started.

`tools/sign-release.sh <tag> <unsigned-folder> <output-folder>` signs files built with `tools/build-release.sh`
without GitHub, to look at a release first. `WMANAGER_RELEASE_TEST=1` signs with a self-signed test certificate made
for that release only, named "wmanager test release <tag> (not a publisher's)", which no company should trust (CI's
check, and trying things out).

### Signed tags

Releases come from signed tags only (decided 2026-12-29). The workflow builds a draft for any tag pushed, so whoever
holds a token that can push tags could otherwise get a commit of theirs built; `sign-release.sh <tag>` builds and
signs only a tag signed by one of the keys in `tools/release-tag-signers`, read from the maintainer's own checkout
(not from the tag's commit), and refuses a lightweight tag, an annotated one without a signature, one signed by any
other key, and a signed tag whose own name (in the signed tag object) isn't the name it was pushed under: the
maintainer's older tag pushed as a newer version's would otherwise pass the signature check. The keys are SSH keys,
checked by `ssh-keygen` (OpenSSH 8.2 or later) against that file as its allowed signers: one file of public keys in
the repository, no keyring, and the same tool everywhere. An OpenPGP or X.509 signature is never taken, whatever
keys the computer's keyring trusts. The file starts with no key, so no release can be signed until the maintainer
adds theirs, once:

```bash
ssh-keygen -t ed25519 -C 'wmanager release tags' -f ~/.ssh/wmanager-release-tags    # with a passphrase
printf 'release-tags namespaces="git" %s\n' "$(cut -d' ' -f1,2 ~/.ssh/wmanager-release-tags.pub)" \
    >> tools/release-tag-signers                                                  # then a pull request
git config gpg.format ssh                                     # in this repository: tags signed with that key
git config user.signingKey ~/.ssh/wmanager-release-tags
```

A key on a security key works too (`ssh-keygen -t ed25519-sk`: a touch for each tag). The tag-signing key is not the
release key: it says which commit is a release, the release key signs the files. A key that leaves (a new
maintainer, a lost laptop) is removed from the file in a pull request; the tags it signed stay as they are. The
workflow doesn't check the signature: the `release.yml` it runs is the tagged commit's, written by whoever pushed
the tag, so only the maintainer's check counts.

## The release key

The certificate is the maintainer's choice (decided 2026-11-28): a self-signed one, whose key is in a file (PEM)
here, or a bought OV or EV certificate. A publicly trusted one makes Windows show the publisher's name; a self-signed
one makes Windows show an unknown publisher, which is safe only after `wmanager-sign check-installer`. Since June
2023 a publicly trusted code-signing certificate's key is never in a file: it is on a hardware token or the issuer's
signing service. `sign-release.sh` signs with a key on a token through PKCS #11 (decided 2026-12-03: a self-signed
certificate now, a bought one later):

```bash
sudo apt install libengine-pkcs11-openssl pkcs11-provider     # osslsigncode's engine, openssl's provider
WMANAGER_RELEASE_CERT=~/wmanager-release/cert.pem \
WMANAGER_RELEASE_KEY='pkcs11:token=<the token's label>;object=<the key's label>;type=private' \
WMANAGER_RELEASE_PKCS11_MODULE=/usr/lib/x86_64-linux-gnu/<the token's module>.so \
WMANAGER_RELEASE_TIMESTAMP_URL=<the issuer's timestamp service> tools/sign-release.sh v2.0.0
```

The certificate is the token's, exported as PEM with its chain after it; the token's PIN is asked once, as a
passphrase is, and reaches the token through a file only the user reads (osslsigncode's `-readpass`, the key URI's
`pin-source`), never a command line. CI signs a release so with a SoftHSM token (`tests/ci/check-release-token.sh`, in
a clean Ubuntu 24.04 container: on GitHub's runner image itself osslsigncode crashed with the token; worth trying
with a SoftHSM token on the maintainer's computer first, the script run there as it is).
A service that only signs Authenticode would need `SHA256SUMS.sig` made another way. Moving to a bought certificate is
[a new release key](#a-new-release-key).

**A timestamp.** `WMANAGER_RELEASE_TIMESTAMP_URL` names an RFC 3161 timestamp service, the certificate's issuer's
(its documentation names the address), which dates each program's Authenticode signature (osslsigncode's `-ts`):
Windows then takes a signature made while the certificate was valid as valid after it has expired too. Without one,
a signature is valid only as long as the certificate is, so every release signed with it, and the installers the
server tags from its agent, show an unknown publisher from the day it expires; a bought certificate lives about a
year. So it is required with a key on a token (`pkcs11:`, a bought certificate's: refused before the PIN is asked);
with a key in a file (the self-signed certificate of 10 years, a test) `sign-release.sh` signs without one and says
so. The timestamp is added after the byte-for-byte comparison, so it doesn't touch the reproducible build, and
`SHA256SUMS` names the programs as signed, timestamp and all. CI signs with a timestamp service of its own
(`tests/ci/tsa.py`), the token's release too, and checks the installer's tag on a timestamped signature
(`tests/ci/check-certtag.sh`).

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
set. It takes no release older than the newest it installed ([Updating wmanager-sign](sign.md#updating-wmanager-sign)):
after a release is withdrawn, a newer one follows, or administrators go back with `wmanager-sign update -older`.

### The first release signed for good

v2.0: decided 2026-12-09 (before, v1.2, decided 2026-12-06, v1.1 not being released on its own). The releases before
it aren't released on their own, their features go out with v2.0, and the key is made when v2.0 is ready. Step by
step; only the certificate's SHA-256 leaves the maintainer's computer. Tried on 2026-12-03 with a throwaway key: the
certificate made as above with a passphrase, a release built from `main` and signed (the passphrase typed at the
prompt), `checkrelease` and the `openssl ... | sha256sum` above giving the same SHA-256, the programs' Authenticode
signatures valid.

1. **The key**, on the maintainer's own computer: the certificate as above. Keep `key.pem` and its passphrase apart
   (the passphrase in a password manager), and a copy of both offline: a key lost is a new release key ([A new
   release key](#a-new-release-key)), and the computers follow only once their administrators sign it.
2. **Its SHA-256** goes into a pull request, merged before the tag: `ReleaseCert` in
   `sign/internal/app/update.go`, and the SHA-256 written here (for "none yet") and in the README.
3. **The tag** on `main`, after that merge: `git tag v2.0.0 && git push origin v2.0.0`; the `release` workflow
   makes the draft.
4. **Signing**: `WMANAGER_RELEASE_CERT=... WMANAGER_RELEASE_KEY=... tools/sign-release.sh v2.0.0` (as in
   [Releasing](#releasing)). Its last line names the release certificate's SHA-256: the one of step 2.
5. **After it**: `wmanager-sign` downloaded from the release and checked by hand (its SHA-256 in `SHA256SUMS`, the
   release certificate's in the README); from then on `wmanager-sign update` takes the next releases itself. In each
   company, an administrator sets the release certificate on the panel's version page (the server keeps the releases
   signed with the one a state names) and signs a state naming the version; the computers take it at their
   scheduled update (the agent first, then the payload).

### A new release key

When the release key has to change (it expires, or is lost or leaked), the last release signed with the old key
names the new certificate: `WMANAGER_NEXT_RELEASE_CERT=<new cert.pem> tools/sign-release.sh <tag>` adds
`next-release-certificate.cer`, in `SHA256SUMS` signed with the old key. `wmanager-sign update` trusts the new one
once it has installed that release (and the old one's releases no more); the README and this page name the new
SHA-256. The computers follow when their administrators set the new certificate on the version's page and sign the
next state (the panel's releases are those signed with the certificate a state names). A leaked key can name a next
one too: then the new certificate is published here and in the README, and `wmanager-sign` is downloaded again by
hand and checked.

The logs show the version (`wmanager v2.0.0 provisioning: ...`, also in Loki); a copy run from a git checkout has no
`VERSION` file and logs just `wmanager`.

**The agent's signature.** wmanager-server tags the release's signed `wmanager-agent.exe` for a company's installer
(the tag is outside the signature) and never signs one itself: a release key on a server would let a hacked server
sign a program of its own. The self-hosting kit fetches it (`./selfhosted.sh agent`, also run by `init`), checked
against `SHA256SUMS`.

#!/usr/bin/env bash
# wmanager: builds the files of a release from a git tag (.github/workflows/release.yml runs it; it also runs
# locally, to look at a release before publishing it).
#
# Usage: tools/build-release.sh <tag> <output-folder>          e.g. tools/build-release.sh v0.1.0 dist
#
# Creates in output-folder:
#   wmanager-<tag>.zip   the files of the tag, without tests/ and .github/, plus VERSION; the folder inside is wmanager/
#   install.ps1          the installer the one-liner downloads (also in the ZIP)
#   wmanager-agent.exe   v1's agent, built from the tag and signed (Authenticode): what wmanager-server tags for a
#                        company's installer (docs/agent.md). The server never signs it: a release key there would
#                        let a hacked server sign a program of its own
#   release-certificate.cer  the certificate that signed it (DER), which a company's state names
#   SHA256SUMS           SHA-256 of them all, checked by install.ps1 and the self-hosting kit before they use a file
# The agent is signed with WMANAGER_SIGN_CERT (PEM, the certificate first, then its chain) and WMANAGER_SIGN_KEY (PEM)
# when they name files; else, until releases are signed for good (stage 6), with a self-signed test certificate made
# here for this release only, for which Windows shows an unknown publisher: an installer of such a release is safe
# only after wmanager-sign check-installer.
# Needs git, zip, sha256sum, go, osslsigncode and openssl.
set -euo pipefail

die() { echo "ERROR: $*" >&2; exit 1; }

[[ $# -eq 2 ]] || die "usage: $0 <tag> <output-folder>"
tag=$1
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "the tag must look like vX.Y.Z or vX.Y.Z-rc1 ('$tag')"
for c in git zip sha256sum go osslsigncode openssl; do command -v "$c" >/dev/null || die "$c not found"; done
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
git -C "$root" rev-parse -q --verify "refs/tags/$tag^{commit}" >/dev/null || die "tag $tag not found"

mkdir -p "$2"
out=$(cd "$2" && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# git archive applies .gitattributes, so the scripts keep CRLF and their BOM, as Windows PowerShell 5.1 needs
git -C "$root" archive --format=tar --prefix=wmanager/ "$tag" | tar -x -C "$work"
rm -rf "$work/wmanager/tests" "$work/wmanager/.github"
printf '%s\r\n' "$tag" > "$work/wmanager/VERSION"

# The same tag gives the same ZIP: file times from the tagged commit, permissions that don't depend on the
# builder's umask (zip stores them), fixed order, no extra attributes
stamp=$(git -C "$root" log -1 --format=%ct "$tag^{commit}")
chmod -R u=rwX,go=rX "$work/wmanager"
find "$work/wmanager" -exec touch -h -d "@$stamp" {} +
rm -f "$out/wmanager-$tag.zip"
# zip stores local time: TZ=UTC makes the ZIP the same on every machine
(cd "$work" && find wmanager -print | LC_ALL=C sort | TZ=UTC zip -qX -@ "$out/wmanager-$tag.zip")
cp "$work/wmanager/install.ps1" "$out/install.ps1"

# The agent, from the tag's own files: the same tag and Go version give the same program before it is signed (no
# paths, no build id, no VCS stamp, the baseline amd64)
# GOENV=off: no settings of the builder's own (go env -w) take part
(cd "$work/wmanager" && echo "Building the agent with $(GOENV=off go version)." &&
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 GOAMD64=v1 GOENV=off go build -trimpath -buildvcs=false \
    -ldflags "-s -w -buildid=" -o "$work/agent-unsigned.exe" ./agent/cmd/wmanager-agent)
cert=${WMANAGER_SIGN_CERT:-} key=${WMANAGER_SIGN_KEY:-}
if [[ -z $cert || -z $key ]]; then
    [[ -z $cert && -z $key ]] || die "WMANAGER_SIGN_CERT and WMANAGER_SIGN_KEY go together"
    cert=$work/test-release.pem key=$work/test-release.key
    # 2 years; with no timestamp, Windows takes its signature as valid only as long as the certificate is
    (umask 077; openssl req -x509 -newkey rsa:3072 -sha256 -days 730 -nodes -keyout "$key" -out "$cert" \
        -subj "/CN=wmanager test release $tag (not a publisher's)" -addext "basicConstraints=critical,CA:FALSE" \
        -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=codeSigning" 2>"$work/openssl.log") ||
        { cat "$work/openssl.log" >&2; die "couldn't make the test certificate"; }
    echo "Signing with a self-signed test certificate (stage 6 brings the release's own)."
fi
rm -f "$out/wmanager-agent.exe" "$out/release-certificate.cer" # osslsigncode doesn't overwrite
osslsigncode sign -certs "$cert" -key "$key" -h sha256 -n "wmanager agent" -i "https://github.com/lechup/wmanager" \
    -in "$work/agent-unsigned.exe" -out "$out/wmanager-agent.exe" >/dev/null
openssl x509 -in "$cert" -outform DER -out "$out/release-certificate.cer"
(cd "$out" && sha256sum "wmanager-$tag.zip" install.ps1 wmanager-agent.exe release-certificate.cer > SHA256SUMS)
echo "Done: $out/wmanager-$tag.zip, install.ps1, wmanager-agent.exe, release-certificate.cer, SHA256SUMS"

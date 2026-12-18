#!/usr/bin/env bash
# wmanager: signs a release with the release key, on the maintainer's computer (decided 2026-11-30: the key never goes
# to GitHub; docs/releases.md).
#
# Usage:
#   tools/sign-release.sh <tag>                  the draft release CI built for the tag: its unsigned files downloaded,
#                                                built again here and compared byte for byte, signed, uploaded, and the
#                                                release published
#   tools/sign-release.sh <tag> <in> <out>       signs the unsigned files in <in> (tools/build-release.sh's) into
#                                                <out>, nothing downloaded or published: to look at a release first,
#                                                and CI's check
#
# The release key: WMANAGER_RELEASE_CERT (PEM: the certificate, then its chain) and WMANAGER_RELEASE_KEY (PEM, its
# passphrase asked here once, if it has one), or a key on a token (a bought certificate's: since June 2023 never in a
# file): WMANAGER_RELEASE_KEY its PKCS #11 URI (pkcs11:token=...;object=...) and WMANAGER_RELEASE_PKCS11_MODULE the
# token's PKCS #11 module (its .so), the token's PIN asked here once; needs libp11's engine (osslsigncode) and
# pkcs11-provider (openssl), e.g. apt install libengine-pkcs11-openssl pkcs11-provider. WMANAGER_RELEASE_TEST=1 instead: a self-signed test certificate made for
# this release only, "wmanager test release <tag> (not a publisher's)", which no company should trust.
# WMANAGER_NEXT_RELEASE_CERT (PEM) names the next release certificate (a new release key): written as
# next-release-certificate.cer, in SHA256SUMS signed with this key, so wmanager-sign trusts it from then on.
#
# Writes, besides the files of the release:
#   wmanager-agent.exe, wmanager-sign.exe   signed with Authenticode
#   release-certificate.cer                 the certificate (DER), which a company's state names by its SHA-256
#   SHA256SUMS                              the SHA-256 of every file
#   SHA256SUMS.sig                          SHA256SUMS signed with the release key: a raw signature of its SHA-256,
#                                           ECDSA or RSA PKCS #1 v1.5 (openssl dgst -sha256 -sign), which the agent and
#                                           wmanager-sign check with the certificate's public key (verify.VerifyRelease)
# Needs git, docker, sha256sum, cmp, osslsigncode, openssl, go, and gh for a draft release.
set -euo pipefail

die() { echo "ERROR: $*" >&2; exit 1; }

[[ $# -eq 1 || $# -eq 3 ]] || die "usage: $0 <tag> | $0 <tag> <unsigned-folder> <output-folder>"
tag=$1
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "the tag must look like vX.Y.Z or vX.Y.Z-rc1 ('$tag')"
for c in sha256sum cmp osslsigncode openssl go; do command -v "$c" >/dev/null || die "$c not found"; done
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
programs=(wmanager-agent.exe wmanager-sign.exe)
files=("wmanager-$tag.zip" "wmanager-server-$tag.zip" wmanager-agent.exe wmanager-sign.exe wmanager-sign-linux-amd64)

if [[ $# -eq 1 ]]; then
    command -v gh >/dev/null || die "gh not found"
    in=$work/ci out=$work/signed
    gh release view "$tag" --json isDraft -q .isDraft | grep -qx true || die "$tag is not a draft release (CI makes one on the tag)"
    echo "The draft's files, as CI built them:"
    gh release download "$tag" -D "$in" -p 'wmanager-*' -p unsigned.sha256
    (cd "$in" && sha256sum -c --quiet unsigned.sha256) || die "the draft's files don't match its own unsigned.sha256"
    echo "Built again here, from the tag:"
    git -C "$root" fetch -q --tags origin
    "$root/tools/build-release.sh" "$tag" "$work/local" | tail -1
    for f in "${files[@]}"; do
        cmp -s "$in/$f" "$work/local/$f" || die "$f isn't the same here as CI built it: not reproducible, nothing signed"
    done
    echo "The same bytes, file by file."
else
    in=$2 out=$3
    for f in "${files[@]}"; do [[ -f $in/$f ]] || die "$in/$f not found"; done
fi
mkdir -p "$out"

# The release key
cert=${WMANAGER_RELEASE_CERT:-} key=${WMANAGER_RELEASE_KEY:-}
if [[ ${WMANAGER_RELEASE_TEST:-} == 1 ]]; then
    [[ -z $cert && -z $key ]] || die "WMANAGER_RELEASE_TEST=1 or a release key, not both"
    cert=$work/test-release.pem key=$work/test-release.key
    # 2 years; with no timestamp, Windows takes its signature as valid only as long as the certificate is
    (umask 077; openssl req -x509 -newkey rsa:3072 -sha256 -days 730 -nodes -keyout "$key" -out "$cert" \
        -subj "/CN=wmanager test release $tag (not a publisher's)" -addext "basicConstraints=critical,CA:FALSE" \
        -addext "keyUsage=critical,digitalSignature" -addext "extendedKeyUsage=codeSigning" 2>"$work/openssl.log") ||
        { cat "$work/openssl.log" >&2; die "couldn't make the test certificate"; }
    echo "Signing with a self-signed test certificate: no company should trust this release."
fi
[[ -n $cert && -n $key ]] || die "name the release key: WMANAGER_RELEASE_CERT and WMANAGER_RELEASE_KEY (or WMANAGER_RELEASE_TEST=1)"
token=
if [[ $key == pkcs11:* ]]; then
    token=${WMANAGER_RELEASE_PKCS11_MODULE:-}
    [[ -n $token && -f $token ]] || die "a key on a token (pkcs11:...) needs WMANAGER_RELEASE_PKCS11_MODULE: the token's PKCS #11 module (.so)"
    [[ -f $cert ]] || die "$cert not found (the token's certificate as PEM, then its chain)"
else
    [[ -f $cert && -f $key ]] || die "$cert or $key not found"
fi
# Its passphrase, or the token's PIN, asked once, kept in a file only this user may read for the run (never on a
# command line: the PIN reaches the token through osslsigncode's -readpass and the URI's pin-source)
readpass=() passin=()
signcode=(-key "$key") signsums=(-sign "$key")
if [[ -n $token ]] || grep -q ENCRYPTED "$key"; then
    pass=$work/pass
    what="The release key's passphrase"
    [[ -n $token ]] && what="The token's PIN"
    IFS= read -rsp "$what: " p </dev/tty; echo   # as typed: spaces at its ends kept
    (umask 077; printf '%s' "$p" > "$pass")
    unset p
    readpass=(-readpass "$pass") passin=(-passin "file:$pass")
fi
if [[ -n $token ]]; then
    sep='?'
    [[ $key == *'?'* ]] && sep='&'
    # The PIN file's path in the URI, every byte percent-encoded (a ; & ? or % of TMPDIR's would split or change it)
    enc=$(printf '%s' "$pass" | od -An -tx1 -v | tr -d ' \n' | sed 's/../%&/g')
    signcode=(-pkcs11module "$token" -key "$key")
    signsums=(-provider pkcs11 -provider default -sign "$key${sep}pin-source=file:$enc")
    passin=()
    export PKCS11_PROVIDER_MODULE=$token
fi

for f in "${files[@]}"; do
    rm -f "$out/$f"
    if [[ " ${programs[*]} " == *" $f "* ]]; then
        name=${f%.exe}
        osslsigncode sign -certs "$cert" "${signcode[@]}" "${readpass[@]}" -h sha256 -n "$name" \
            -i "https://github.com/lechup/wmanager" -in "$in/$f" -out "$out/$f" >/dev/null || die "couldn't sign $f"
    else
        cp "$in/$f" "$out/$f"
    fi
done
openssl x509 -in "$cert" -outform DER -out "$out/release-certificate.cer"
extra=()
if [[ -n ${WMANAGER_NEXT_RELEASE_CERT:-} ]]; then
    openssl x509 -in "$WMANAGER_NEXT_RELEASE_CERT" -outform DER -out "$out/next-release-certificate.cer" ||
        die "WMANAGER_NEXT_RELEASE_CERT isn't a certificate"
    extra=(next-release-certificate.cer)
    echo "Naming the next release certificate: $(sha256sum < "$out/next-release-certificate.cer" | cut -d' ' -f1)"
fi
(cd "$out" && sha256sum "${files[@]}" release-certificate.cer "${extra[@]}" > SHA256SUMS)
openssl dgst -sha256 "${signsums[@]}" "${passin[@]}" -out "$out/SHA256SUMS.sig" "$out/SHA256SUMS" ||
    die "couldn't sign SHA256SUMS"
if [[ -n ${pass:-} ]]; then rm -f "$pass"; fi   # the passphrase or PIN no longer needed
# What the agent and wmanager-sign will check, checked here first
(cd "$root" && go run ./tools/checkrelease "$out") || die "the signed release doesn't check"
echo "Signed: $out (the release certificate's SHA-256: $(sha256sum < "$out/release-certificate.cer" | cut -d' ' -f1))"

if [[ $# -eq 1 ]]; then
    gh release upload "$tag" --clobber "$out"/wmanager-agent.exe "$out"/wmanager-sign.exe "$out"/release-certificate.cer \
        "$out"/SHA256SUMS "$out"/SHA256SUMS.sig "${extra[@]/#/$out/}"
    gh release delete-asset "$tag" unsigned.sha256 -y
    gh release edit "$tag" --draft=false
    echo "Published: $(gh release view "$tag" --json url -q .url)"
fi

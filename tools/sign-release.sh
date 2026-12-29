#!/usr/bin/env bash
# wmanager: signs a release with the release key, on the maintainer's computer (decided 2026-11-30: the key never goes
# to GitHub; docs/releases.md).
#
# Usage:
#   tools/sign-release.sh <tag>                  the draft release CI built for the tag (a tag signed by a key of
#                                                tools/release-tag-signers, on origin's main): its unsigned files
#                                                downloaded, built again here and compared byte for byte, signed; then every file
#                                                of the release uploaded from here, anything else in the draft deleted,
#                                                the draft checked to be exactly these files, the release published, and
#                                                what it then offers downloaded and checked again (not the same: made a
#                                                draft again)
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
# WMANAGER_RELEASE_TIMESTAMP_URL: the RFC 3161 timestamp service (the certificate's issuer's) that dates each program's
# signature, which Windows then takes as valid after the certificate has expired too; required with a key on a token
# (a bought certificate, of a year or so), a warning without it otherwise.
# WMANAGER_NEXT_RELEASE_CERT (PEM) names the next release certificate (a new release key): written as
# next-release-certificate.cer, in SHA256SUMS signed with this key, so wmanager-sign trusts it from then on.
# The draft is the GitHub repository's of origin (WMANAGER_RELEASE_REPO=owner/name names another), whatever folder
# this runs in.
#
# Writes, besides the files of the release:
#   wmanager-agent.exe, wmanager-sign.exe   signed with Authenticode
#   release-certificate.cer                 the certificate (DER), which a company's state names by its SHA-256
#   SHA256SUMS                              the SHA-256 of every file
#   SHA256SUMS.sig                          SHA256SUMS signed with the release key: a raw signature of its SHA-256,
#                                           ECDSA or RSA PKCS #1 v1.5 (openssl dgst -sha256 -sign), which the agent and
#                                           wmanager-sign check with the certificate's public key (verify.VerifyRelease)
# Needs git, docker, sha256sum, cmp, osslsigncode, openssl, go, and gh and ssh-keygen (OpenSSH 8.2 or later) for a
# draft release.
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
    for c in gh ssh-keygen; do command -v "$c" >/dev/null || die "$c not found"; done
    # The keys that may sign a release's tag: this checkout's file (changed in a pull request), not the tag's
    signers=$root/tools/release-tag-signers
    grep -Eq '^[[:space:]]*[^#[:space:]]' "$signers" 2>/dev/null ||
        die "no key in tools/release-tag-signers: a release's tag must be signed, and no key may sign one yet (docs/releases.md, \"Signed tags\")"
    repo=${WMANAGER_RELEASE_REPO:-}
    if [[ -z $repo ]]; then
        origin=$(git -C "$root" remote get-url origin) || die "no origin here: name the repository, WMANAGER_RELEASE_REPO=owner/name"
        repo=$(sed -E 's#^(https://|ssh://)?([^@/]+@)?github\.com[:/]##; s#/$##; s#\.git$##' <<< "$origin")
    fi
    [[ $repo =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "not a GitHub repository: '$repo' (WMANAGER_RELEASE_REPO=owner/name)"
    in=$work/ci out=$work/signed
    gh release view "$tag" -R "$repo" --json isDraft -q .isDraft | grep -qx true ||
        die "$tag is not a draft release of $repo (CI makes one on the tag)"
    echo "The draft's files, as CI built them ($repo):"
    gh release download "$tag" -R "$repo" -D "$in" -p 'wmanager-*' -p unsigned.sha256
    (cd "$in" && sha256sum -c --quiet unsigned.sha256) || die "the draft's files don't match its own unsigned.sha256"
    # The tag as origin has it (one here that differs stops the fetch), and only a commit on origin's main, which went
    # through a pull request (review, tests), is built and signed: the workflow's own check is the tag's, which
    # whoever pushes a tag writes. A main rewritten on origin (not a fast-forward of the one here) stops the fetch too.
    git -C "$root" fetch -q --tags origin refs/heads/main:refs/remotes/origin/main ||
        die "couldn't fetch origin's tags and main (above): a tag that differs from the one here, or a main rewritten?"
    commit=$(git -C "$root" rev-parse -q --verify "refs/tags/$tag^{commit}") || die "tag $tag not found"
    # Only a tag signed by a key of the file (decided 2026-12-29): an SSH signature (git tag -s, gpg.format=ssh),
    # checked by ssh-keygen against the file; an OpenPGP or X.509 one is never taken (their programs replaced by
    # false), whatever keys this computer's own keyrings hold
    [[ $(git -C "$root" cat-file -t "refs/tags/$tag") == tag ]] ||
        die "$tag is a lightweight tag, not a signed one (git tag -s): nothing built or signed"
    signed=$(git -C "$root" -c gpg.ssh.allowedSignersFile="$signers" -c gpg.ssh.program=ssh-keygen \
        -c gpg.openpgp.program=false -c gpg.x509.program=false verify-tag "refs/tags/$tag" 2>&1) ||
        die "$tag isn't signed by a key of tools/release-tag-signers: nothing built or signed
$signed"
    # The signature covers the tag object, not the ref's name: an older signed tag of the maintainer's pushed as
    # refs/tags/<a newer version> would pass, and old code be published as the newest. So the object's own name (its
    # "tag" header, which the signature covers) must be this tag's, and it must name the commit itself
    header=$(git -C "$root" cat-file tag "refs/tags/$tag" | sed '/^$/q')
    named=$(sed -n 's/^tag //p' <<< "$header")
    [[ $named == "$tag" && $(sed -n 's/^type //p' <<< "$header") == commit ]] ||
        die "refs/tags/$tag holds a tag signed as '$named', not $tag (another version's tag pushed under this name?): nothing built or signed"
    echo "The tag's signature: $(grep -m1 '^Good' <<< "$signed")"
    git -C "$root" merge-base --is-ancestor "$commit" refs/remotes/origin/main ||
        die "$tag ($commit) is not on origin's main: nothing built or signed"
    echo "Signing $tag = $commit: $(git -C "$root" log -1 --format='%s (%an, %ad)' --date=short "$commit")"
    echo "Built again here, from the tag:"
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
    # 2 years; with no timestamp (WMANAGER_RELEASE_TIMESTAMP_URL), Windows takes its signature as valid only as long
    # as the certificate is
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
# The programs' signatures dated by a timestamp service: without one, Windows takes a signature as valid only while
# the certificate is, and every release signed with it, installers given out included, turns "unknown publisher" the
# day it expires. Asked for before the passphrase or PIN.
ts=()
if [[ -n ${WMANAGER_RELEASE_TIMESTAMP_URL:-} ]]; then
    [[ $WMANAGER_RELEASE_TIMESTAMP_URL =~ ^https?://[^[:space:]]+$ ]] ||
        die "WMANAGER_RELEASE_TIMESTAMP_URL: the timestamp service's http:// or https:// address ('$WMANAGER_RELEASE_TIMESTAMP_URL')"
    ts=(-ts "$WMANAGER_RELEASE_TIMESTAMP_URL")
elif [[ -n $token ]]; then
    die "a key on a token (a bought certificate's) needs WMANAGER_RELEASE_TIMESTAMP_URL: its issuer's timestamp service (RFC 3161)"
else
    echo "Warning: no WMANAGER_RELEASE_TIMESTAMP_URL: the programs' signatures carry no timestamp, valid for Windows only until the certificate expires."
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
        osslsigncode sign -certs "$cert" "${signcode[@]}" "${readpass[@]}" -h sha256 "${ts[@]}" -n "$name" \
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

# The release as GitHub has it, downloaded into $1, is exactly the files signed here, byte for byte
same_as_signed() {
    local f
    gh release download "$tag" -R "$repo" -D "$1" || return 1
    [[ $(cd "$1" && ls -A | LC_ALL=C sort) == "$(cd "$out" && ls -A | LC_ALL=C sort)" ]] || return 1
    for f in "$out"/*; do cmp -s "$f" "$1/${f##*/}" || return 1; done
    (cd "$root" && go run ./tools/checkrelease "$1") > /dev/null
}

if [[ $# -eq 1 ]]; then
    # Every file of the release from here, the ZIPs and the Linux program too: the draft's could have been replaced
    # since they were compared (by anyone with the repository's token), and nothing else stays in it
    (cd "$out" && gh release upload "$tag" -R "$repo" --clobber *)
    declare -A signed=()
    for f in "$out"/*; do signed[${f##*/}]=1; done
    gh release view "$tag" -R "$repo" --json assets -q '.assets[].name' > "$work/assets"
    while IFS= read -r a; do
        [[ -z $a || -n ${signed[$a]:-} ]] && continue
        echo "Deleting $a from the draft: not a file signed here"
        gh release delete-asset "$tag" "$a" -R "$repo" -y < /dev/null
    done < "$work/assets"
    same_as_signed "$work/draft" || die "the draft isn't exactly the files signed here (changed meanwhile?): nothing published"
    gh release edit "$tag" -R "$repo" --draft=false
    # What the world now gets, checked as the agent will
    if ! same_as_signed "$work/published"; then
        gh release edit "$tag" -R "$repo" --draft=true || true
        die "the PUBLISHED release isn't the files signed here: made a draft again; look at it before anything else"
    fi
    echo "Published: $(gh release view "$tag" -R "$repo" --json url -q .url)"
fi

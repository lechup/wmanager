#!/usr/bin/env bash
# wmanager: builds the files of a release from a git tag, unsigned (.github/workflows/release.yml runs it for the
# draft release; tools/sign-release.sh runs it again on the maintainer's computer and compares, byte for byte, before
# the release key signs anything: docs/releases.md).
#
# Usage: tools/build-release.sh <tag> <output-folder>          e.g. tools/build-release.sh v0.1.0 dist
#
# Creates in output-folder, the same bytes on every machine for the same tag:
#   wmanager-<tag>.zip         the payload: the files of the tag, without tests/, .github/ and server/ (no computer
#                              uses the server's files), plus VERSION; the folder inside is wmanager/
#   wmanager-server-<tag>.zip  the self-hosting kit's: the same with server/ (examples/selfhosted builds the server's
#                              image from it)
#   wmanager-agent.exe         v1's agent, unsigned: tools/sign-release.sh signs it (Authenticode); it holds
#                              wmanager-cp.dll, the second factor's Credential Provider (v1.5, part 45b), built
#                              first with mingw-w64 (agent/internal/cpdll/src/build.sh), the agent with the tag cpdll
#   wmanager-sign.exe          wmanager-sign for Windows (Windows' WebAuthn), unsigned
#   wmanager-sign-linux-amd64  wmanager-sign for Linux (libfido2)
#                              (both know their version, the tag: -X .../sign/internal/app.Version; `update` refuses
#                              a release older than the newest installed)
#   unsigned.sha256            the SHA-256 of them all, as sha256sum writes it
# The programs are built in the image tools/release-image names (Go, and for wmanager-sign on Linux its C toolchain),
# pinned by its digest, with libfido2's and mingw-w64's packages from the Debian snapshot it names: without them the
# maintainer's build couldn't match CI's.
# Needs git, zip, sha256sum and docker.
set -euo pipefail

die() { echo "ERROR: $*" >&2; exit 1; }

[[ $# -eq 2 ]] || die "usage: $0 <tag> <output-folder>"
tag=$1
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$ ]] || die "the tag must look like vX.Y.Z or vX.Y.Z-rc1 ('$tag')"
for c in git zip sha256sum docker; do command -v "$c" >/dev/null || die "$c not found"; done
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
rm -f "$out/wmanager-$tag.zip" "$out/wmanager-server-$tag.zip"
# zip stores local time: TZ=UTC makes the ZIP the same on every machine. The payload without server/, which no computer
# uses (most of the bytes); the kit's ZIP with it (decided 2026-12-18)
(cd "$work" && find wmanager -path wmanager/server -prune -o -print | LC_ALL=C sort | TZ=UTC zip -qX -@ "$out/wmanager-$tag.zip")
(cd "$work" && find wmanager -print | LC_ALL=C sort | TZ=UTC zip -qX -@ "$out/wmanager-server-$tag.zip")

# The programs, from the tag's own files, in the pinned image: no paths, no build id, no VCS stamp, the baseline amd64;
# GOENV=off: no settings of the builder's own take part. libfido2-dev, and whatever apt pulls in with it, comes from
# Debian as it was at the snapshot tools/release-image names (snapshot.debian.org; the image's own suite, from its
# os-release), not from the live mirrors, which move between CI's build and the maintainer's: the image's own
# sources removed, so a snapshot that can't be reached stops the build rather than taking today's packages. Their
# versions are printed.
# wmanager-sign gets the tag as its version: the tag given here, the same for CI's build and the maintainer's, so the
# same tag still gives the same bytes (its form checked above: nothing a command line could take otherwise).
image=$(grep -v '^#' "$root/tools/release-image" | head -1)
[[ $image == *@sha256:* ]] || die "tools/release-image names no image by its digest"
snapshot=$(sed -n 's/^debian-snapshot=//p' "$root/tools/release-image")
[[ $snapshot =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || die "tools/release-image names no Debian snapshot (debian-snapshot=YYYYMMDDTHHMMSSZ)"
mkdir -p "$work/bin"
docker run --rm -v "$work/wmanager:/src:ro" -v "$work/bin:/out" -w /src -e HOME=/tmp -e GOCACHE=/tmp/gocache \
    -e GOPATH=/tmp/gopath -e GOFLAGS=-mod=readonly -e GOENV=off -e "WM_TAG=$tag" -e "WM_SNAPSHOT=$snapshot" "$image" \
    bash -euo pipefail -c '
    . /etc/os-release
    rm -f /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list
    deb="deb [check-valid-until=no] https://snapshot.debian.org/archive"
    printf "%s\n" "$deb/debian/$WM_SNAPSHOT $VERSION_CODENAME main" "$deb/debian/$WM_SNAPSHOT $VERSION_CODENAME-updates main" \
        "$deb/debian-security/$WM_SNAPSHOT $VERSION_CODENAME-security main" > /etc/apt/sources.list
    apt-get -o Acquire::Retries=5 -o APT::Update::Error-Mode=any update -qq >/dev/null   # an index not fetched: an error
    apt-get -o Acquire::Retries=5 install -y -qq --no-install-recommends libfido2-dev g++-mingw-w64-x86-64-win32 >/dev/null
    echo "Building with $(go version), libfido2 $(dpkg-query -W -f "\${Version}" libfido2-dev)," \
        "mingw-w64 $(dpkg-query -W -f "\${Version}" g++-mingw-w64-x86-64-win32) (Debian $VERSION_CODENAME at $WM_SNAPSHOT)."
    # The agent holds the provider of the second factor (v1.5, part 45b): the DLL built first, into a copy of the files
    # (the tag files are read-only here), then embedded (-tags cpdll); its SHA-256 printed
    cp -a /src /tmp/build && cd /tmp/build
    sh agent/internal/cpdll/src/build.sh
    echo "wmanager-cp.dll: $(sha256sum agent/internal/cpdll/wmanager-cp.dll | cut -c1-64)"
    flags=(-trimpath -buildvcs=false -ldflags "-s -w -buildid=")
    sign=(-trimpath -buildvcs=false -ldflags "-s -w -buildid= -X github.com/lechup/wmanager/sign/internal/app.Version=$WM_TAG")
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 GOAMD64=v1 go build -tags cpdll "${flags[@]}" -o /out/wmanager-agent.exe ./agent/cmd/wmanager-agent
    CGO_ENABLED=0 GOOS=windows GOARCH=amd64 GOAMD64=v1 go build "${sign[@]}" -o /out/wmanager-sign.exe ./sign/cmd/wmanager-sign
    CGO_ENABLED=1 GOOS=linux GOARCH=amd64 GOAMD64=v1 go build -tags fido2 "${sign[@]}" -o /out/wmanager-sign-linux-amd64 ./sign/cmd/wmanager-sign
    chown -R '"$(id -u):$(id -g)"' /out'
for f in wmanager-agent.exe wmanager-sign.exe wmanager-sign-linux-amd64; do
    rm -f "$out/$f"
    cp "$work/bin/$f" "$out/$f"
done
chmod 755 "$out/wmanager-sign-linux-amd64"
(cd "$out" && sha256sum "wmanager-$tag.zip" "wmanager-server-$tag.zip" wmanager-agent.exe wmanager-sign.exe \
    wmanager-sign-linux-amd64 > unsigned.sha256)
echo "Done, unsigned: $out/wmanager-$tag.zip, wmanager-server-$tag.zip, wmanager-agent.exe, wmanager-sign.exe," \
    "wmanager-sign-linux-amd64, unsigned.sha256"

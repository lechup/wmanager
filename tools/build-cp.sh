#!/usr/bin/env bash
# wmanager: builds wmanager-cp.dll, the second factor's Credential Provider (v1.5, part 45b;
# agent/internal/cpdll/src), as a release builds it: in the image tools/release-image names for it (cp-image=, Debian's
# own by its digest: bookworm's mingw-w64 10 lacks Windows' Credential Provider headers, trixie's 12 has them), with
# mingw-w64 from the Debian snapshot the same file names. tools/build-release.sh runs it before the agent, which embeds
# the DLL (-tags cpdll); CI runs it to build and test the same DLL.
#
# Usage: tools/build-cp.sh <files' root> <output-folder>    e.g. tools/build-cp.sh . agent/internal/cpdll
# The files' root holds agent/internal/cpdll/src (read only); the output folder gets wmanager-cp.dll. Needs docker.
set -euo pipefail

die() { echo "ERROR: $*" >&2; exit 1; }

[[ $# -eq 2 ]] || die "usage: $0 <files' root> <output-folder>"
src=$(cd "$1/agent/internal/cpdll/src" && pwd)
mkdir -p "$2"
out=$(cd "$2" && pwd)
root=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
image=$(sed -n 's/^cp-image=//p' "$root/tools/release-image")
[[ $image == *@sha256:* ]] || die "tools/release-image names no provider's image by its digest (cp-image=)"
snapshot=$(sed -n 's/^debian-snapshot=//p' "$root/tools/release-image")
[[ $snapshot =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || die "tools/release-image names no Debian snapshot (debian-snapshot=YYYYMMDDTHHMMSSZ)"

# The snapshot over HTTP: the image has no CA certificates, and apt checks the snapshot's Release by Debian's keys,
# which the image holds, and each package by its hash. Its own sources removed, so a snapshot not reached stops the
# build rather than taking the live mirrors' packages. The files copied first (the source is read only here): the
# DLL's bytes don't depend on the folder (trial 58).
docker run --rm -v "$src:/src:ro" -v "$out:/out" -e "WM_SNAPSHOT=$snapshot" "$image" bash -euo pipefail -c '
    . /etc/os-release
    rm -f /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list
    deb="deb [check-valid-until=no] http://snapshot.debian.org/archive"
    printf "%s\n" "$deb/debian/$WM_SNAPSHOT $VERSION_CODENAME main" "$deb/debian/$WM_SNAPSHOT $VERSION_CODENAME-updates main" \
        "$deb/debian-security/$WM_SNAPSHOT $VERSION_CODENAME-security main" > /etc/apt/sources.list
    apt-get -o Acquire::Retries=5 -o APT::Update::Error-Mode=any update -qq >/dev/null   # an index not fetched: an error
    apt-get -o Acquire::Retries=5 install -y -qq --no-install-recommends g++-mingw-w64-x86-64-win32 >/dev/null 2>&1
    echo "Building wmanager-cp.dll with mingw-w64 $(dpkg-query -W -f "\${Version}" g++-mingw-w64-x86-64-win32)," \
        "its headers $(dpkg-query -W -f "\${Version}" mingw-w64-x86-64-dev) (Debian $VERSION_CODENAME at $WM_SNAPSHOT)."
    cp -a /src /tmp/src
    sh /tmp/src/build.sh /out/wmanager-cp.dll
    chown '"$(id -u):$(id -g)"' /out/wmanager-cp.dll'
echo "wmanager-cp.dll: $(sha256sum "$out/wmanager-cp.dll" | cut -c1-64)"

# The "same bytes everywhere" build installs libfido2-dev from the live Debian mirrors at build time

- Severity: minor
- Confidence: plausible (the unpinned install is confirmed; that a Debian update changes the produced bytes was not reproduced)
- Where: tools/build-release.sh:54-59; tools/release-image; docs/releases.md:29-33

## What is wrong
The Go and C toolchains are pinned by the image's digest, but inside that image the build runs

```bash
apt-get update -qq >/dev/null && apt-get install -y -qq --no-install-recommends libfido2-dev >/dev/null
```
which takes `libfido2-dev` and its dependencies (`libfido2-1`, `libcbor`, `libssl-dev`, `libudev-dev`, `zlib1g-dev`, possibly newer `libc6-dev`/`libssl3` pulled in by them) at whatever versions bookworm, bookworm-updates and bookworm-security hold at that minute. The script prints the version, but nothing fixes it.

`wmanager-sign-linux-amd64` is the one program built with cgo against those headers and libraries. CI builds it when the tag is pushed; the maintainer builds it again later (hours or days). A Debian point release or security update in between can change headers, the symbol versions the linker records, or the `NEEDED` names, and then the two builds differ.

It also means an old tag can't be rebuilt to the same bytes once bookworm has moved on, and not at all once bookworm leaves the mirrors.

## How it fails
`v2.0.0` is tagged on a Friday; Debian publishes an OpenSSL or libfido2 update on Saturday; on Monday `tools/sign-release.sh v2.0.0` stops with "wmanager-sign-linux-amd64 isn't the same here as CI built it: not reproducible, nothing signed". The failure is safe, but the release is blocked until the tag is pushed again, and the maintainer can't tell this from "CI built something else", which is exactly the alarm the comparison exists for.

## How to fix
Make the C dependencies part of what is pinned. Either:
- build and publish a small image of the project's own (`FROM golang:…@sha256:… ` + `RUN apt-get install libfido2-dev`), and name **its** digest in `tools/release-image`; the build then needs no network for packages; or
- keep the upstream image and install from a dated snapshot: write `deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/<YYYYMMDDTHHMMSSZ> bookworm main` (and the same for `debian-security`) over the image's sources before `apt-get update`, with the date kept in `tools/release-image` next to the digest.

Either way add `--network none` to the `go build` part if modules are vendored or pre-fetched, so the compile step itself can't reach anything.

## How to test
`tests/ci/check-release.sh` builds twice within a minute on one machine, so it can't see this. After the fix: build a tag, then build it again with the system clock's date irrelevant (e.g. a week later, or with the local apt cache cleared) and compare `unsigned.sha256`. A CI check can assert that `build-release.sh` contains no `apt-get install` without a snapshot source.

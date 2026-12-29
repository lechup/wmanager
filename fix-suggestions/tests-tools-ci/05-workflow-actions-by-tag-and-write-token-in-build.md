# The workflows name their actions by a movable tag, and the release job holds a write token through its build

- Severity: minor
- Confidence: confirmed
- Where: .github/workflows/release.yml:12-13, :20, :33; .github/workflows/tests.yml:28, 45, 62, 92, 94, 170, 172, 190

## What is wrong
Every action is referenced by a major-version tag (`actions/checkout@v7`, `actions/setup-go@v7`). A tag can be moved to other code; only a full commit SHA names fixed code. The repository pins everything else that enters a release by digest (`tools/release-image`, `server/Dockerfile`), so this is the one unpinned input.

In `release.yml` it matters more than in `tests.yml`:

```yaml
permissions:
  contents: write
jobs:
  release:
    steps:
      - uses: actions/checkout@v7
        with:
          fetch-depth: 0
```
The whole job, the checkout action included, runs with a token that can write the repository's contents: push to branches that aren't protected, move tags, and edit **any** release, published ones too. `actions/checkout` also leaves that token in `.git/config` for the rest of the job (`persist-credentials` defaults to true), although only the last step (`gh release create`) needs it; the build step in between runs a container that installs packages from the network.

The design already assumes CI may lie about what it built (the maintainer rebuilds and compares). It doesn't cover a write token used for something else: replacing an asset of an already published release, or of a draft between the maintainer's download and publish (see 01).

## How it fails
The `v7` tag of an action is moved (a compromised maintainer account upstream, as has happened to widely used actions). The next tag push here runs that code with `contents: write`: it swaps `wmanager-sign.exe` in the previous published release. People who download it by hand without comparing its SHA-256 run it.

## How to fix
- Pin by commit, with the version as a comment, in both workflows: `uses: actions/checkout@<40-hex-sha> # v7.x.y`. Let Dependabot (`package-ecosystem: github-actions`) propose the updates.
- Split `release.yml` into two jobs: `build` with `permissions: contents: read` and `persist-credentials: false` on the checkout, which runs the "tag must be on main" check and `tools/build-release.sh` and uploads `dist/` as a workflow artifact; and `publish` with `contents: write`, which only downloads that artifact and runs `gh release create ... -R "$GITHUB_REPOSITORY"` (no checkout, no build, no third-party code besides the artifact download).
- Add `persist-credentials: false` to the checkouts of `tests.yml` too (nothing there pushes).

## How to test
Push a throwaway `v0.0.0-rcN` tag on a fork: the draft release must appear with the same six files as today, and `sha256sum -c unsigned.sha256` must pass on them. `grep -n 'uses:' .github/workflows/*.yml | grep -v '@[0-9a-f]\{40\}'` must print nothing (this can be a CI step).

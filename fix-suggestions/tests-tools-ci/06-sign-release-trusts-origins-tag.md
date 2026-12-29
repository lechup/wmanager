# sign-release.sh signs whatever commit origin says the tag is; the "tag must be on main" check exists only in the workflow the tag itself supplies

- Severity: minor
- Confidence: confirmed (the missing check); the attack needs write access to the repository and a maintainer's clone without the tag
- Where: tools/sign-release.sh:52-56; tools/build-release.sh:29, 37; .github/workflows/release.yml:24-26

## What is wrong
The only check that a release's tag went "through a pull request (review, tests)" is this step of `release.yml`:

```yaml
- name: The tag must be on main
  run: git merge-base --is-ancestor "$GITHUB_SHA" origin/main
```
A workflow triggered by a tag push runs the `release.yml` **of the tagged commit**. Whoever can push a tag can tag a commit whose `release.yml` has no such step, so the check protects against a mistake, not against the party docs/releases.md names ("taking over the repository or CI isn't enough").

The maintainer's side doesn't repeat it. `sign-release.sh` does

```bash
git -C "$root" fetch -q --tags origin
"$root/tools/build-release.sh" "$tag" "$work/local" | tail -1
```
and `build-release.sh` builds `refs/tags/$tag` as it now is locally. If the maintainer's clone already has the tag (they made it there), `git fetch --tags` refuses a different one from origin and the script stops: good. If the clone doesn't have it (another computer, a fresh clone, the tag deleted locally), the tag is taken from origin as it is: CI and the local build then agree byte for byte on whatever commit origin names, and it is signed. Nothing shows the maintainer which commit is being signed.

## How it fails
The maintainer tags `v2.0.1` on the desktop and pushes. Someone with the repository's token moves `v2.0.1` on origin to a commit that isn't on `main` (with the workflow's check removed); CI drafts it. The maintainer signs on the laptop that holds the release key, whose clone has no `v2.0.1`: fetch takes origin's tag, both builds match, the release key signs code nobody reviewed.

## How to fix
In `sign-release.sh`, before building, in the one-argument mode:

```bash
commit=$(git -C "$root" rev-parse "refs/tags/$tag^{commit}")
git -C "$root" merge-base --is-ancestor "$commit" origin/main || die "$tag ($commit) is not on origin/main"
echo "Signing $tag = $commit: $(git -C "$root" log -1 --format='%s (%an, %ad)' "$commit")"
read -rp "Is this the commit you tagged? Type its first 8 characters: " typed </dev/tty
[[ $typed == "${commit:0:8}" ]] || die "not confirmed"
```
(`origin/main` can be moved by the same party, so the typed confirmation, or better a signed tag, is what counts.) Stronger: make releases from signed tags (`git tag -s`) and have `sign-release.sh` run `git verify-tag "$tag"` against the maintainer's own key; document that in docs/releases.md step 1.

## How to test
In a copy of the repository with a bare "origin": make a tag on a side branch that isn't merged, run the one-argument mode with a fake `gh` (see 01): it must stop with "not on origin/main" before anything is built. With the tag on main, a wrong typed prefix must stop it.

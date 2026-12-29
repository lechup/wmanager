# sign-release.sh publishes draft assets it compared earlier but never re-uploads, and any extra asset in the draft

- Severity: important
- Confidence: confirmed
- Where: tools/sign-release.sh:49-56 (download, compare), tools/sign-release.sh:136-139 (upload, publish); docs/releases.md:3-6 (the promise)

## What is wrong
In the one-argument mode the script downloads the draft's files, compares them byte for byte with the local build, signs, and then uploads **only** the files it changed or made:

```bash
gh release upload "$tag" --clobber "$out"/wmanager-agent.exe "$out"/wmanager-sign.exe "$out"/release-certificate.cer \
    "$out"/SHA256SUMS "$out"/SHA256SUMS.sig "${extra[@]/#/$out/}"
gh release delete-asset "$tag" unsigned.sha256 -y
gh release edit "$tag" --draft=false
```

`wmanager-<tag>.zip`, `wmanager-server-<tag>.zip` and `wmanager-sign-linux-amd64` are left as whatever assets the draft holds at the moment `gh release edit --draft=false` runs. They were equal to the local build when they were downloaded (line 49), but between that download and the publish there is the whole local Docker build, the passphrase prompt and the signing: minutes. Nothing checks the draft again.

Also, the download takes only `-p 'wmanager-*' -p unsigned.sha256` and the comparison loops over the five names of `files`. An asset with any other name in the draft (or one named `wmanager-…` that isn't in `files`) is never looked at and is published with the release, under the maintainer's name, without being in `SHA256SUMS`.

docs/releases.md says "taking over the repository or CI isn't enough to publish a release that computers would take". Whoever holds the repository's or CI's write token can edit a draft release's assets.

A smaller thing in the same block: the `gh` commands run in the caller's working directory, not in `$root`, and without `-R`; started from inside another repository's folder they address that repository.

## How it fails
1. The maintainer pushes `v2.0.0`; CI makes the draft.
2. The maintainer runs `tools/sign-release.sh v2.0.0`; the download and the comparison pass.
3. While the local build runs (or while the passphrase prompt waits), someone with the repository's write token replaces `wmanager-server-v2.0.0.zip` in the draft and adds `wmanager-setup.exe`.
4. The script uploads the signed programs and `SHA256SUMS`, and publishes. The release page now offers a kit ZIP that isn't the one the maintainer built (a self-hoster who unpacks it without checking `SHA256SUMS` builds the server from it) and a program nobody reviewed. The computers themselves refuse the changed ZIP (its hash is not the one in the signed `SHA256SUMS`), so the result for them is a release that can't be installed.

## How to fix
Make the published release consist of exactly the files in `$out`, uploaded from the maintainer's computer, and check it after publishing:

```bash
# every file of the signed release, from here (the ZIPs and the Linux program too)
(cd "$out" && gh release upload "$tag" --clobber -R "$repo" "${files[@]}" release-certificate.cer SHA256SUMS SHA256SUMS.sig "${extra[@]}")
# nothing else stays in the draft
want=" ${files[*]} release-certificate.cer SHA256SUMS SHA256SUMS.sig ${extra[*]} "
gh release view "$tag" -R "$repo" --json assets -q '.assets[].name' | while read -r a; do
    [[ $want == *" $a "* ]] || gh release delete-asset "$tag" "$a" -y -R "$repo"
done
gh release edit "$tag" --draft=false -R "$repo"
# what the world now gets, checked as the agent will
gh release download "$tag" -R "$repo" -D "$work/published"
(cd "$root" && go run ./tools/checkrelease "$work/published") || die "the PUBLISHED release doesn't check: take it down"
[[ $(ls "$work/published" | wc -l) -eq $(wc -w <<<"$want") ]] || die "the published release has files SHA256SUMS doesn't name"
```

Set `repo` once (e.g. `repo=$(git -C "$root" remote get-url origin)` reduced to `owner/name`, or a constant) and pass `-R "$repo"` to every `gh` call, or `cd "$root"` first.

## How to test
`tests/ci/check-release.sh` never runs the one-argument mode. Add a fake `gh` on `PATH` (a small script keeping the "draft" in a folder: `release view|download|upload|delete-asset|edit`) and check: (a) a draft whose ZIP is swapped after the download ends published with the maintainer's ZIP; (b) an extra asset in the draft is gone from the published set; (c) the run fails when the set downloaded after publishing doesn't pass `checkrelease`.

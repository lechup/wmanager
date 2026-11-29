# Releases

Computers installed from the internet get the latest release, not whatever is on `main`. To release, after the
changes are merged:

```bash
git tag v0.2.0 && git push origin v0.2.0
```

The `release` workflow checks that the tag is on `main`, builds the files with `tools/build-release.sh` and publishes
them as a GitHub release: `wmanager-v0.2.0.zip` (the repository without `tests/` and `.github/`, plus a `VERSION`
file), `install.ps1`, v1's agent `wmanager-agent.exe` (built from the tag, signed with Authenticode), the certificate
that signed it, `release-certificate.cer`, and `SHA256SUMS`. The sums prove a download is complete and intact, not who built it: whoever can
publish releases in the repository decides what computers install, so guard that access (and the main branch). A tag with a suffix, e.g. `v0.2.0-rc1`, becomes a pre-release, which
"latest" skips; install it with `-Tag v0.2.0-rc1`. `tools/build-release.sh v0.2.0 dist` builds the same files
locally, to look at them first.

**The agent's signature.** wmanager-server tags the release's signed `wmanager-agent.exe` for a company's installer
(the tag is outside the signature) and never signs one itself: a release key on a server would let a hacked server
sign a program of its own. The self-hosting kit fetches it (`./selfhosted.sh agent`, also run by `init`), checked
against `SHA256SUMS`, which proves it whole, not who made it: the kit says its source and its certificate's
SHA-256, to compare with the release's page. `tools/build-release.sh` signs with the certificate and key that `WMANAGER_SIGN_CERT` and
`WMANAGER_SIGN_KEY` name (PEM files); without them, as until releases are signed for good (stage 6, decided
2026-11-29), with a self-signed test certificate made for that release only, named "wmanager test release <tag>
(not a publisher's)", valid for 2 years (there is no timestamp, so Windows takes the signature as valid only as long
as the certificate is). The same tag and Go version give the same agent before it is signed. Windows shows an unknown publisher for it, so an installer of such a release is safe only
after `wmanager-sign check-installer`. CI builds a release on a tag of its own and checks the signature, the sums,
and the kit fetching the agent (`tests/ci/check-release.sh`).

The logs show the version (`wmanager v0.2.0 provisioning: ...`, also in Loki); a copy run from a git checkout has no
`VERSION` file and logs just `wmanager`. Computers that are already installed don't follow "latest": with a management
source, name the new release in each source (see [Updating wmanager](groups.md#updating-wmanager)).

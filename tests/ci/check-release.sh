#!/usr/bin/env bash
# CI: a release's files (tools/build-release.sh) on a tag made here, in a copy of the repository: the agent built
# and signed (here with the self-signed test certificate, as until stage 6), the certificate that signed it, and
# SHA256SUMS of them all; then the self-hosting kit fetching that agent (selfhosted.sh agent, from the release
# here through file://), and refusing one that doesn't match its SHA256SUMS.
# Usage: tests/ci/check-release.sh   (needs git, go, osslsigncode, openssl, zip, curl)
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tag=v0.0.0-ci
failed=0
ok() { echo "ok    $*"; }
fail() { echo "FAIL  $*"; failed=$((failed + 1)); }

git clone -q --no-local "$root" "$work/repo"
git -C "$work/repo" -c user.name=ci -c user.email=ci@example.test tag "$tag"
rel=$work/releases/$tag
"$work/repo/tools/build-release.sh" "$tag" "$rel" > "$work/build.txt"

(cd "$rel" && sha256sum -c --quiet SHA256SUMS) && ok "SHA256SUMS of the release" || fail "SHA256SUMS"
for f in "wmanager-$tag.zip" install.ps1 wmanager-agent.exe release-certificate.cer; do
    grep -q "  $f\$" "$rel/SHA256SUMS" || fail "$f not in SHA256SUMS"
done
openssl x509 -inform DER -in "$rel/release-certificate.cer" -out "$work/release.pem"
if osslsigncode verify -CAfile "$work/release.pem" -in "$rel/wmanager-agent.exe" > "$work/verify.txt" 2>&1; then
    ok "the agent is signed by the release's certificate"
else
    fail "the agent's signature: $(cat "$work/verify.txt")"
fi
grep -q "test release $tag (not a publisher's)" <(openssl x509 -in "$work/release.pem" -noout -subject) &&
    ok "a test release says its certificate is a test's" || fail "the test certificate's name"

# The kit of that release, fetching its agent
kit=$work/kit/wmanager
mkdir -p "$kit/examples"
cp -r "$root/examples/selfhosted" "$root/examples/grafana" "$kit/examples/"
printf '%s\r\n' "$tag" > "$kit/VERSION"
cd "$kit/examples/selfhosted"
rm -rf agent
if WMANAGER_RELEASES="file://$work/releases" ./selfhosted.sh agent > fetch.txt 2>&1 &&
    cmp -s agent/wmanager-agent.exe "$rel/wmanager-agent.exe" && [[ $(cat agent/VERSION) == "$tag" ]]; then
    ok "the kit fetches its release's agent"
else
    fail "the kit's agent: $(cat fetch.txt)"
fi
# Fetched again only for another version; a file that doesn't match SHA256SUMS is refused, nothing kept
rm -rf agent
cp "$rel/wmanager-agent.exe" "$work/good.exe"
printf 'x' >> "$rel/wmanager-agent.exe"
if WMANAGER_RELEASES="file://$work/releases" ./selfhosted.sh agent > fetch.txt 2>&1 || [[ -f agent/wmanager-agent.exe ]]; then
    fail "an agent that doesn't match SHA256SUMS was kept: $(cat fetch.txt)"
else
    ok "an agent that doesn't match SHA256SUMS is refused"
fi
cp "$work/good.exe" "$rel/wmanager-agent.exe"
if WMANAGER_RELEASES="file://$work/nowhere" ./selfhosted.sh agent > fetch.txt 2>&1; then
    fail "no release found, yet no error"
else
    ok "a release that isn't there is said"
fi

if ((failed)); then
    echo "$failed checks failed"
    exit 1
fi
echo "All checks passed."

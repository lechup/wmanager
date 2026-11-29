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
grep -q "Its signing certificate: SHA-256 $(sha256sum "$rel/release-certificate.cer" | cut -c1-64)" fetch.txt &&
    ok "the certificate's fingerprint is said" || fail "no fingerprint said: $(cat fetch.txt)"
# Kept, it is checked again each time: a changed or missing file is fetched again
printf 'x' >> agent/wmanager-agent.exe
rm agent/release-certificate.cer
if WMANAGER_RELEASES="file://$work/releases" ./selfhosted.sh agent > fetch.txt 2>&1 &&
    cmp -s agent/wmanager-agent.exe "$rel/wmanager-agent.exe" && cmp -s agent/release-certificate.cer "$rel/release-certificate.cer"; then
    ok "a kept agent that changed is fetched again"
else
    fail "a kept agent that changed: $(cat fetch.txt)"
fi
# A release whose file doesn't match its SHA256SUMS is refused: nothing fetched is kept, and the changed agent kept
# before is no longer said to be the release's
cp "$rel/wmanager-agent.exe" "$work/good.exe"
printf 'x' >> "$rel/wmanager-agent.exe"
printf 'x' >> agent/wmanager-agent.exe # so that it is fetched
if WMANAGER_RELEASES="file://$work/releases" ./selfhosted.sh agent > fetch.txt 2>&1; then
    fail "an agent that doesn't match SHA256SUMS was taken: $(cat fetch.txt)"
elif ! grep -q "doesn't match the release's SHA256SUMS" fetch.txt || ls agent/.fetch.* > /dev/null 2>&1 || [[ -f agent/VERSION ]]; then
    fail "the refusal: $(cat fetch.txt)"
else
    ok "an agent that doesn't match SHA256SUMS is refused, nothing left behind"
fi
cp "$work/good.exe" "$rel/wmanager-agent.exe"
if WMANAGER_RELEASES="file://$work/nowhere" ./selfhosted.sh agent > fetch.txt 2>&1; then
    fail "no release found, yet no error"
else
    ok "a release that isn't there is said"
fi
WMANAGER_RELEASES="http://example.com" ./selfhosted.sh agent > fetch.txt 2>&1 && fail "a release over http taken" ||
    ok "a release over http is refused"
# A checkout (no VERSION): none fetched, unless a version is given
rm -f "$kit/VERSION"
rm -rf agent
WMANAGER_RELEASES="file://$work/releases" ./selfhosted.sh agent > fetch.txt 2>&1 && [[ ! -f agent/wmanager-agent.exe ]] &&
    grep -q "give the release" fetch.txt && ok "a checkout fetches none by itself" || fail "a checkout: $(cat fetch.txt)"
WMANAGER_RELEASES="file://$work/releases" ./selfhosted.sh agent "$tag" > fetch.txt 2>&1 &&
    cmp -s agent/wmanager-agent.exe "$rel/wmanager-agent.exe" && ok "a checkout fetches the release given" ||
    fail "a checkout with a release given: $(cat fetch.txt)"
printf 'x' >> agent/wmanager-agent.exe
WMANAGER_RELEASES="file://$work/releases" ./selfhosted.sh agent > fetch.txt 2>&1 &&
    cmp -s agent/wmanager-agent.exe "$rel/wmanager-agent.exe" && ok "a checkout checks its kept agent again" ||
    fail "a checkout's kept agent: $(cat fetch.txt)"

# The release signed with a certificate given (stage 6's way), and built again into the same folder
cd "$work"
openssl req -x509 -newkey rsa:3072 -sha256 -days 2 -nodes -keyout given.key -out given.pem -subj "/CN=wmanager publisher (ci)" \
    -addext "extendedKeyUsage=codeSigning" 2>/dev/null
for run in 1 2; do
    if ! WMANAGER_SIGN_CERT="$work/given.pem" WMANAGER_SIGN_KEY="$work/given.key" "$work/repo/tools/build-release.sh" "$tag" "$work/given" > "build$run.txt" 2>&1; then
        fail "the release with a certificate given (run $run): $(cat "build$run.txt")"
    fi
done
openssl x509 -in given.pem -outform DER -out given.cer
cmp -s given.cer given/release-certificate.cer && osslsigncode verify -CAfile given.pem -in given/wmanager-agent.exe > /dev/null 2>&1 &&
    ok "signed with the certificate given, and built again over the same folder" || fail "the certificate given"

if ((failed)); then
    echo "$failed checks failed"
    exit 1
fi
echo "All checks passed."

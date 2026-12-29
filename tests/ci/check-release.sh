#!/usr/bin/env bash
# CI: a release on a tag made here, in a copy of the repository: built twice (tools/build-release.sh, in the pinned
# image) to the same bytes, as the maintainer's build must match CI's; signed (tools/sign-release.sh, here with a
# self-signed test certificate): the programs with Authenticode, SHA256SUMS and its signature, which checkrelease
# refuses once a byte changes; then the self-hosting kit fetching that agent (selfhosted.sh agent, from the release
# here through file://), and refusing one that doesn't match its SHA256SUMS. Also signed with a key on a token
# (check-release-token.sh, a SoftHSM one), and the draft's mode publishing exactly the files signed (a stand-in for
# gh: tests/ci/fake-gh), of a tag signed by a key of tools/release-tag-signers only (a throwaway one here).
# Usage: tests/ci/check-release.sh   (needs git, docker, go, osslsigncode, openssl, zip, unzip, curl, ssh-keygen; gpg
# for the OpenPGP-signed tag's check)
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'kill "${tsa_pid:-}" 2>/dev/null || true; rm -rf "$work"' EXIT
tag=v0.0.0-ci
# The clean Ubuntu 24.04 of the token's signing (below), pinned by its digest
ubuntu=ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
failed=0
ok() { echo "ok    $*"; }
fail() { echo "FAIL  $*"; failed=$((failed + 1)); }

# A timestamp service of the test's own (tests/ci/tsa.py), for the signatures dated by one
python3 "$root/tests/ci/tsa.py" "$work/tsa" & tsa_pid=$!
for _ in $(seq 1 100); do [[ -s $work/tsa/url ]] && break; sleep 0.1; done
[[ -s $work/tsa/url ]] || { echo "ERROR: the test's timestamp service didn't start" >&2; exit 1; }
tsa_url=$(cat "$work/tsa/url")
git clone -q --no-local "$root" "$work/repo"
# The copy's main: one root commit of HEAD's tree (its files byte for byte, HEAD's dates), whatever the checkout's
# history: CI's is shallow (actions/checkout's depth 1), and a shallow history can't be pushed into the draft mode's
# bare origin below. Nothing fetched; the on-main and tag checks there are against this main
copy_root=$(cd "$work/repo" && GIT_AUTHOR_DATE=$(git log -1 --format=%aI) GIT_COMMITTER_DATE=$(git log -1 --format=%cI) \
    git -c user.name=ci -c user.email=ci@example.test commit-tree -m "CI's copy of $(git rev-parse --short HEAD)" 'HEAD^{tree}')
git -C "$work/repo" checkout -q -B ci-main "$copy_root"
# The tag signed, as a release's must be (git tag -s, an SSH key: a throwaway one, the maintainer's in its place)
ssh-keygen -q -t ed25519 -N '' -C 'ci tag key' -f "$work/tagkey"
ssh-keygen -q -t ed25519 -N '' -C 'another key' -f "$work/otherkey"
tagger=(-c user.name=ci -c user.email=ci@example.test -c gpg.format=ssh)
git -C "$work/repo" "${tagger[@]}" -c user.signingkey="$work/tagkey" tag -s -m "$tag" "$tag"
rel=$work/releases/$tag
"$work/repo/tools/build-release.sh" "$tag" "$work/unsigned" > "$work/build.txt"
"$work/repo/tools/build-release.sh" "$tag" "$work/again" > "$work/build2.txt"
cmp -s "$work/unsigned/unsigned.sha256" "$work/again/unsigned.sha256" && ok "built twice, the same bytes" ||
    fail "not reproducible: $(diff "$work/unsigned/unsigned.sha256" "$work/again/unsigned.sha256")"
# wmanager-sign knows its version, the tag (-X .../sign/internal/app.Version: its update refuses an older release)
for f in wmanager-sign.exe wmanager-sign-linux-amd64; do
    grep -aqF "$tag" "$work/unsigned/$f" && ok "$f knows its version, $tag" || fail "$f doesn't hold its version $tag"
done
WMANAGER_RELEASE_TEST=1 "$work/repo/tools/sign-release.sh" "$tag" "$work/unsigned" "$rel" > "$work/sign.txt" 2>&1 ||
    fail "signing: $(cat "$work/sign.txt")"
grep -q "checkrelease: SHA256SUMS signed by the release certificate" "$work/sign.txt" &&
    ok "SHA256SUMS signed, checked as the agent will" || fail "checkrelease: $(cat "$work/sign.txt")"

(cd "$rel" && sha256sum -c --quiet SHA256SUMS) && ok "SHA256SUMS of the release" || fail "SHA256SUMS"
for f in "wmanager-$tag.zip" "wmanager-server-$tag.zip" wmanager-agent.exe wmanager-sign.exe wmanager-sign-linux-amd64 \
    release-certificate.cer; do
    grep -q "  $f\$" "$rel/SHA256SUMS" || fail "$f not in SHA256SUMS"
done
# The payload without the server's files, the kit's ZIP with them (decided 2026-12-18); each list read whole first
# (grep -q stops early, and pipefail would take unzip's broken pipe for a failure)
unzip -Z1 "$rel/wmanager-$tag.zip" > "$work/payload.txt" || fail "the payload's list"
unzip -Z1 "$rel/wmanager-server-$tag.zip" > "$work/kit.txt" || fail "the kit's ZIP's list"
if grep -q '^wmanager/server/' "$work/payload.txt"; then fail "server/ in the payload"; else ok "the payload has no server/"; fi
if grep -qx 'wmanager/server/Dockerfile' "$work/kit.txt"; then ok "the kit's ZIP has server/"; else
    fail "no server/Dockerfile in the kit's ZIP"; fi
cp -r "$rel" "$work/changed"
printf ' ' >> "$work/changed/SHA256SUMS"
(cd "$root" && go run ./tools/checkrelease "$work/changed") > /dev/null 2>&1 && fail "a changed SHA256SUMS checked" ||
    ok "a changed SHA256SUMS is refused"
rm -rf "$work/changed"
openssl x509 -inform DER -in "$rel/release-certificate.cer" -out "$work/release.pem"
for f in wmanager-agent.exe wmanager-sign.exe; do
    if osslsigncode verify -CAfile "$work/release.pem" -in "$rel/$f" > "$work/verify.txt" 2>&1; then
        ok "$f is signed by the release's certificate"
    else
        fail "$f's signature: $(cat "$work/verify.txt")"
    fi
done
grep -q "test release $tag (not a publisher's)" <(openssl x509 -in "$work/release.pem" -noout -subject) &&
    ok "a test release says its certificate is a test's" || fail "the test certificate's name"
# The same release signed with a key on a token (a bought certificate's), in an Ubuntu 24.04 container with SoftHSM and
# the PKCS #11 packages: the same each time (on GitHub's runner itself osslsigncode crashed signing through the token,
# 2026-12-03, with the very packages that work in a clean Ubuntu 24.04: the runner image's own setup); Go from here,
# the timestamp service too (the host's network)
goroot=$(go env GOROOT)
docker run --rm --network host -e CI=1 -e WM_CI_TSA=/tsa \
    -e PATH=/usr/local/go/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    -v "$root:$root:ro" -v "$goroot:/usr/local/go:ro" -v "$work/unsigned:/unsigned:ro" -v "$work/tsa:/tsa:ro" -w "$root" "$ubuntu" bash -c '
        export DEBIAN_FRONTEND=noninteractive GOCACHE=/tmp/gocache GOPATH=/tmp/gopath
        apt-get -qq update > /dev/null && apt-get -qq install -y --no-install-recommends softhsm2 \
            libengine-pkcs11-openssl pkcs11-provider osslsigncode openssl git ca-certificates bsdutils > /dev/null
        git config --global --add safe.directory "*"
        tests/ci/check-release-token.sh "$1" /unsigned' _ "$tag" || failed=$((failed + 1))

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
# Over plain http: the same release, served here, so that only the refusal can make it fail (not a missing file or
# no network), and the refusal it says
port=$(python3 -c 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
python3 -m http.server --bind 127.0.0.1 --directory "$work/releases" "$port" > /dev/null 2>&1 & http_server=$!
for _ in $(seq 1 50); do curl -fs -o /dev/null "http://127.0.0.1:$port/$tag/SHA256SUMS" && break; sleep 0.1; done
rm -rf agent
if ! curl -fs -o /dev/null "http://127.0.0.1:$port/$tag/SHA256SUMS"; then
    fail "the release served over http for the check: nothing at http://127.0.0.1:$port"
elif WMANAGER_RELEASES="http://127.0.0.1:$port" ./selfhosted.sh agent "$tag" > fetch.txt 2>&1; then
    fail "a release over http taken: $(cat fetch.txt)"
elif ! grep -q 'WMANAGER_RELEASES must be https://' fetch.txt || [[ -e agent/wmanager-agent.exe ]]; then
    fail "a release over http refused for another reason: $(cat fetch.txt)"
else
    ok "a release over http is refused"
fi
kill "$http_server" 2>/dev/null; wait "$http_server" 2>/dev/null || true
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

# The release signed with a key given (the maintainer's, ECDSA here: the RSA test one is above), twice over the same
# folder
cd "$work"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -days 2 -nodes -keyout given.key -out given.pem \
    -subj "/CN=wmanager publisher (ci)" -addext "extendedKeyUsage=codeSigning" 2>/dev/null
for run in 1 2; do
    if ! WMANAGER_RELEASE_CERT="$work/given.pem" WMANAGER_RELEASE_KEY="$work/given.key" "$work/repo/tools/sign-release.sh" \
        "$tag" "$work/unsigned" "$work/given" > "sign$run.txt" 2>&1; then
        fail "the release with a key given (run $run): $(cat "sign$run.txt")"
    fi
done
openssl x509 -in given.pem -outform DER -out given.cer
cmp -s given.cer given/release-certificate.cer && osslsigncode verify -CAfile given.pem -in given/wmanager-agent.exe > /dev/null 2>&1 &&
    grep -q "checkrelease: SHA256SUMS signed" sign2.txt &&
    ok "signed with an ECDSA key given, again over the same folder" || fail "the key given: $(cat sign2.txt)"
# Dated by a timestamp service (WMANAGER_RELEASE_TIMESTAMP_URL): each program's signature carries its time, checked by
# its certificate, and the release still checks; without one, a warning; an address that isn't http(s) refused
if WMANAGER_RELEASE_CERT="$work/given.pem" WMANAGER_RELEASE_KEY="$work/given.key" WMANAGER_RELEASE_TIMESTAMP_URL=$tsa_url \
    "$work/repo/tools/sign-release.sh" "$tag" "$work/unsigned" "$work/timed" > timed.txt 2>&1 &&
    ! grep -q 'no WMANAGER_RELEASE_TIMESTAMP_URL' timed.txt && grep -q "checkrelease: SHA256SUMS signed" timed.txt; then
    for f in wmanager-agent.exe wmanager-sign.exe; do
        if osslsigncode verify -CAfile given.pem -TSA-CAfile "$work/tsa/tsa.pem" -in "$work/timed/$f" > timed-verify.txt 2>&1 &&
            grep -q 'Timestamp Server Signature verification: ok' timed-verify.txt; then
            ok "$f dated by the timestamp service"
        else
            fail "$f's timestamp: $(cat timed-verify.txt)"
        fi
    done
else
    fail "signing with a timestamp: $(cat timed.txt)"
fi
grep -q 'Warning: no WMANAGER_RELEASE_TIMESTAMP_URL' sign1.txt && ok "signing without a timestamp says so" ||
    fail "no warning without a timestamp: $(cat sign1.txt)"
WMANAGER_RELEASE_TEST=1 WMANAGER_RELEASE_TIMESTAMP_URL=ftp://example.test "$work/repo/tools/sign-release.sh" "$tag" \
    "$work/unsigned" "$work/badts" > badts.txt 2>&1 && fail "a timestamp service that isn't http(s) taken" ||
    ok "a timestamp service that isn't http(s) is refused"
# A release naming the next release certificate (a new release key): in SHA256SUMS, signed with this one
if WMANAGER_RELEASE_TEST=1 WMANAGER_NEXT_RELEASE_CERT="$work/given.pem" "$work/repo/tools/sign-release.sh" "$tag" "$work/unsigned" \
    "$work/next" > next.txt 2>&1 && grep -q "  next-release-certificate.cer\$" "$work/next/SHA256SUMS" &&
    cmp -s given.cer "$work/next/next-release-certificate.cer" && grep -q "checkrelease: SHA256SUMS signed" next.txt; then
    ok "a release names the next release certificate"
else
    fail "the next release certificate: $(cat next.txt)"
fi
# The draft's mode (tools/sign-release.sh <tag>) against a stand-in for gh (tests/ci/fake-gh) holding CI's draft, in a
# clone of a bare origin here (main and the tag on it) whose build-release.sh hands over the build made above (the
# byte-for-byte comparison is the same)
signer=$work/signer
git init -q --bare --initial-branch=main "$work/origin.git"   # its HEAD main, which the clone checks out
git -C "$work/repo" push -q "$work/origin.git" HEAD:refs/heads/main "refs/tags/$tag"
git clone -q "$work/origin.git" "$signer"
signers=$signer/tools/release-tag-signers
cp "$signers" "$work/signers.empty"
printf 'ci namespaces="git" %s\n' "$(cut -d' ' -f1,2 "$work/tagkey.pub")" >> "$signers"
cat > "$signer/tools/build-release.sh" <<EOF
#!/usr/bin/env bash
# check-release.sh's stand-in: the build made above, of the tag
set -euo pipefail
[[ \$1 == "$tag" ]] && mkdir -p "\$2" && cp "$work/unsigned"/* "\$2"/ && echo "Done (the build made above)"
EOF
mkdir -p "$work/bin" && cp "$root/tests/ci/fake-gh" "$work/bin/gh"
release=("wmanager-$tag.zip" "wmanager-server-$tag.zip" wmanager-agent.exe wmanager-sign.exe wmanager-sign-linux-amd64
    release-certificate.cer SHA256SUMS SHA256SUMS.sig)
draft() {   # a new draft, as CI makes one
    rm -rf "$work/gh" && mkdir -p "$work/gh/assets" && cp "$work/unsigned"/* "$work/gh/assets/"
    echo true > "$work/gh/draft" && echo "$tag" > "$work/gh/tag"
}
publish() {   # [tag]
    PATH="$work/bin:$PATH" FAKE_GH_DIR=$work/gh WMANAGER_RELEASE_REPO=ci/wmanager WMANAGER_RELEASE_TEST=1 \
        "$signer/tools/sign-release.sh" "${1:-$tag}"
}
names() { (cd "$1" && ls -A | LC_ALL=C sort | tr '\n' ' '); }
draft
# Someone with the repository's token swaps the kit's ZIP and adds two files while the maintainer builds and signs
if FAKE_GH_SWAP=1 publish > publish.txt 2>&1 && [[ -e $work/gh/swapped && $(cat "$work/gh/draft") == false ]] &&
    cmp -s "$work/gh/assets/wmanager-server-$tag.zip" "$work/unsigned/wmanager-server-$tag.zip" &&
    [[ $(names "$work/gh/assets") == "$(printf '%s\n' "${release[@]}" | LC_ALL=C sort | tr '\n' ' ')" ]] &&
    (cd "$root" && go run ./tools/checkrelease "$work/gh/assets") > /dev/null 2>&1; then
    ok "the draft's mode publishes the files signed here only (a ZIP swapped meanwhile put back, files added deleted)"
else
    fail "the draft's mode: $(cat publish.txt) [$(names "$work/gh/assets")]"
fi
# The release changed once published: seen, and made a draft again
draft
if FAKE_GH_TAMPER=1 publish > tamper.txt 2>&1; then
    fail "a release changed once published went unseen: $(cat tamper.txt)"
elif grep -q "the PUBLISHED release isn't the files signed here" tamper.txt && [[ $(cat "$work/gh/draft") == true ]]; then
    ok "a release changed once published is seen, and made a draft again"
else
    fail "a release changed once published: $(cat tamper.txt)"
fi
# A release published already isn't signed again
draft
echo false > "$work/gh/draft"
if publish > nodraft.txt 2>&1; then
    fail "a release that isn't a draft signed: $(cat nodraft.txt)"
elif grep -q "is not a draft release" nodraft.txt; then ok "only a draft is signed"
else fail "a release that isn't a draft: $(cat nodraft.txt)"; fi
# A tag on a commit that isn't on origin's main (pushed by whoever holds the repository's token, with a release.yml
# of its own) stops before anything is built, signed as it may be; the one on main says which commit it signs
side_tag=v0.0.1-side
git -C "$work/repo" "${tagger[@]}" -c user.signingkey="$work/tagkey" tag -s -m "$side_tag" "$side_tag" \
    "$(git -C "$work/repo" -c user.name=ci -c user.email=ci@example.test commit-tree -p HEAD -m 'not on main' 'HEAD^{tree}')"
git -C "$work/repo" push -q "$work/origin.git" "refs/tags/$side_tag"
draft
echo "$side_tag" > "$work/gh/tag"
if publish "$side_tag" > side.txt 2>&1; then
    fail "a tag that isn't on main signed: $(cat side.txt)"
elif grep -q "is not on origin's main: nothing built or signed" side.txt && ! grep -q 'Built again here' side.txt; then
    ok "a tag that isn't on origin's main is refused before anything is built"
else
    fail "a tag that isn't on main: $(cat side.txt)"
fi
grep -q "^Signing $tag = $(git -C "$work/repo" rev-parse "$tag^{commit}"): " publish.txt &&
    ok "the commit signed is said" || fail "no commit said: $(cat publish.txt)"
grep -q "^The tag's signature: Good \"git\" signature for ci with ED25519 key SHA256:" publish.txt &&
    ok "the tag's signer is said" || fail "no tag signer said: $(cat publish.txt)"
# Releases come from signed tags only (decided 2026-12-29): on main, a tag that isn't signed by a key of
# tools/release-tag-signers stops before anything is built: a lightweight one, an annotated one without a signature,
# one signed by another SSH key, one signed with OpenPGP (whatever keys this computer's keyring trusts)
refused() {   # <tag> <what> <the refusal's words>
    draft
    echo "$1" > "$work/gh/tag"
    if publish "$1" > refused.txt 2>&1; then
        fail "$2 signed: $(cat refused.txt)"
    elif grep -qF -- "$3" refused.txt && ! grep -q 'Built again here' refused.txt; then
        ok "$2 is refused before anything is built"
    else
        fail "$2: $(cat refused.txt)"
    fi
}
git -C "$work/repo" tag v0.0.2-light
git -C "$work/repo" "${tagger[@]}" tag -a -m v0.0.3-unsigned v0.0.3-unsigned
git -C "$work/repo" "${tagger[@]}" -c user.signingkey="$work/otherkey" tag -s -m v0.0.4-other v0.0.4-other
git -C "$work/repo" push -q "$work/origin.git" refs/tags/v0.0.2-light refs/tags/v0.0.3-unsigned refs/tags/v0.0.4-other
refused v0.0.2-light "a lightweight tag" "is a lightweight tag, not a signed one"
refused v0.0.3-unsigned "a tag without a signature" "isn't signed by a key of tools/release-tag-signers"
refused v0.0.4-other "a tag signed by another key" "isn't signed by a key of tools/release-tag-signers"
# The maintainer's own signed tag of another version, pushed under a newer version's name: the signature is good, the
# name it covers isn't this one
git -C "$work/repo" "${tagger[@]}" -c user.signingkey="$work/tagkey" tag -s -m v0.0.6-old v0.0.6-old
git -C "$work/repo" push -q "$work/origin.git" "$(git -C "$work/repo" rev-parse refs/tags/v0.0.6-old):refs/tags/v0.0.7-renamed"
refused v0.0.7-renamed "a signed tag pushed under another name" "holds a tag signed as 'v0.0.6-old', not v0.0.7-renamed"
if command -v gpg > /dev/null; then
    export GNUPGHOME=$work/gnupg
    mkdir -m 700 "$GNUPGHOME"
    gpg -q --batch --passphrase '' --quick-gen-key 'ci <ci@example.test>' ed25519 sign never 2> /dev/null
    git -C "$work/repo" -c user.name=ci -c user.email=ci@example.test -c gpg.format=openpgp \
        -c user.signingkey=ci@example.test tag -s -m v0.0.5-pgp v0.0.5-pgp
    git -C "$work/repo" push -q "$work/origin.git" refs/tags/v0.0.5-pgp
    refused v0.0.5-pgp "a tag signed with OpenPGP (a key the keyring trusts)" "isn't signed by a key of tools/release-tag-signers"
    gpgconf --kill gpg-agent 2> /dev/null || true
    unset GNUPGHOME
else
    [[ -n ${CI:-} ]] && fail "gpg missing in CI: the OpenPGP-signed tag untried" || echo "skip  an OpenPGP-signed tag (no gpg)"
fi
# With no key in the file, as the repository starts: no release at all
cp "$signers" "$work/signers.ci" && cp "$work/signers.empty" "$signers"
refused "$tag" "a release while tools/release-tag-signers holds no key" "no key in tools/release-tag-signers"
cp "$work/signers.ci" "$signers"

# Without a key: nothing signed
WMANAGER_RELEASE_CERT= WMANAGER_RELEASE_KEY= "$work/repo/tools/sign-release.sh" "$tag" "$work/unsigned" "$work/nokey" > nokey.txt 2>&1 &&
    fail "signed without a key" || ok "no key, nothing signed"

if ((failed)); then
    echo "$failed checks failed"
    exit 1
fi
echo "All checks passed."

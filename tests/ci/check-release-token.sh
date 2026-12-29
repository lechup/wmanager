#!/usr/bin/env bash
# CI: a release signed with a key on a token, as a bought certificate's is (since June 2023 never in a file): a SoftHSM
# token made here with a P-256 key and its certificate, tools/sign-release.sh given its PKCS #11 URI and module, the
# PIN typed at its prompt (through a pseudo-terminal); the release checked as the agent will (checkrelease) and the
# programs' Authenticode signatures by the token's certificate, dated by a timestamp service (a bought certificate
# lives a year or so: required with a token, refused without one before the PIN is asked).
# Usage: WM_CI_TSA=<folder> tests/ci/check-release-token.sh <tag> <unsigned-folder>   (tools/build-release.sh's; the
# folder of tests/ci/tsa.py, a timestamp service running: its url and tsa.pem; needs softhsm2-util, libp11's engine
# and pkcs11-provider for openssl, osslsigncode, openssl, script, go)
set -euo pipefail

[[ $# -eq 2 ]] || { echo "usage: $0 <tag> <unsigned-folder>" >&2; exit 2; }
tag=$1 unsigned=$2
root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
failed=0
ok() { echo "ok    $*"; }
fail() { echo "FAIL  $*"; failed=$((failed + 1)); }

module=
for m in /usr/lib/softhsm/libsofthsm2.so /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so; do
    [[ -f $m ]] && { module=$m; break; }
done
tsa=${WM_CI_TSA:-}
if [[ -z $module || -z $tsa || ! -s $tsa/url ]] || ! command -v softhsm2-util > /dev/null || ! command -v script > /dev/null; then
    # In CI it must run (the workflow installs SoftHSM): a skip there would leave the token's path untried, unseen
    [[ -n ${CI:-} ]] && { echo "FAIL  a key on a token: SoftHSM, script or the timestamp service missing in CI"; exit 1; }
    echo "skip  a key on a token (no SoftHSM or no timestamp service here)"
    exit 0
fi

# A throwaway token: its PINs are this test's only
export SOFTHSM2_CONF=$work/softhsm2.conf
mkdir -p "$work/tokens"
echo "directories.tokendir = $work/tokens" > "$SOFTHSM2_CONF"
pin=$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
softhsm2-util --init-token --free --label release --so-pin "$pin$pin" --pin "$pin" > /dev/null
# The key made outside and put on the token (SoftHSM through OpenSSL's pkcs11 provider can't make the certificate
# itself), then gone from the disk
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -sha256 -days 30 -nodes -keyout "$work/key.pem" \
    -out "$work/cert.pem" -subj "/CN=wmanager test token release $tag" \
    -addext "basicConstraints=critical,CA:FALSE" -addext "keyUsage=critical,digitalSignature" \
    -addext "extendedKeyUsage=codeSigning" 2> "$work/openssl.txt" || { cat "$work/openssl.txt"; exit 1; }
openssl pkcs8 -topk8 -nocrypt -in "$work/key.pem" -out "$work/key8.pem"
softhsm2-util --import "$work/key8.pem" --token release --label release --id 01 --pin "$pin" > /dev/null
rm -f "$work/key.pem" "$work/key8.pem"

out=$work/signed
sign() {   # <output folder> [timestamp service]
    printf '%s\n' "$pin" | WMANAGER_RELEASE_CERT=$work/cert.pem WMANAGER_RELEASE_KEY='pkcs11:token=release;object=release;type=private' \
        WMANAGER_RELEASE_PKCS11_MODULE=$module WMANAGER_RELEASE_TIMESTAMP_URL=${2:-} \
        script -qec "$(printf '%q ' "$root/tools/sign-release.sh" "$tag" "$unsigned" "$1")" /dev/null
}
# Without a timestamp service: refused, before the PIN is asked
sign "$work/untimed" > "$work/untimed.txt" 2>&1 || true
if grep -q "needs WMANAGER_RELEASE_TIMESTAMP_URL" "$work/untimed.txt" && ! grep -q "The token's PIN" "$work/untimed.txt" &&
    [[ ! -e $work/untimed/wmanager-agent.exe ]]; then
    ok "a key on a token without a timestamp service: refused before the PIN"
else
    fail "a key on a token without a timestamp service: $(tr -d '\r' < "$work/untimed.txt")"
fi
sign "$out" "$(cat "$tsa/url")" > "$work/sign.txt" 2>&1 || true
if grep -q "checkrelease: SHA256SUMS signed by the release certificate" "$work/sign.txt"; then
    ok "a key on a token: SHA256SUMS signed, checked as the agent will"
else
    fail "a key on a token: $(tr -d '\r' < "$work/sign.txt")"
fi
grep -q "The token's PIN" "$work/sign.txt" && ok "the token's PIN asked at the prompt" || fail "no prompt for the token's PIN"
for f in wmanager-agent.exe wmanager-sign.exe; do
    if [[ -f $out/$f ]] && osslsigncode verify -CAfile "$work/cert.pem" -TSA-CAfile "$tsa/tsa.pem" -in "$out/$f" \
        > "$work/verify.txt" 2>&1 && grep -q 'The signature is timestamped' "$work/verify.txt" &&
        grep -q 'Timestamp Server Signature verification: ok' "$work/verify.txt"; then
        ok "$f signed on the token, with a timestamp"
    else
        fail "$f's signature on the token: $(cat "$work/verify.txt" 2>/dev/null)"
    fi
done
[[ $failed -eq 0 ]] || { echo "$failed failed"; exit 1; }

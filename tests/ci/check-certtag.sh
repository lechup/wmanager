#!/usr/bin/env bash
# CI: the installer's tag (internal/certtag) against a real Authenticode signature. A Go exe for Windows is signed
# with osslsigncode by a throwaway leaf certificate under a throwaway CA, with the chain written leaf first, as a
# commercial certificate brings it. Tagging it, re-tagging it, and reading the tag must all leave the signature
# valid. Whether Windows itself accepts it, with EnableCertPaddingCheck on, is trial 2 on a virtual machine. The same
# for a signature dated by a timestamp service (tests/ci/tsa.py), as a release's is with WMANAGER_RELEASE_TIMESTAMP_URL.
set -euo pipefail

work=$(mktemp -d)
trap 'kill "${tsa_pid:-}" 2>/dev/null || true; rm -rf "$work"' EXIT
cd "$(dirname "$0")/../.."
python3 tests/ci/tsa.py "$work/tsa" & tsa_pid=$!

GOOS=windows GOARCH=amd64 go build -trimpath -o "$work/plain.exe" ./trials/cmd/wmtrial
go build -trimpath -o "$work/wmtrial" ./trials/cmd/wmtrial

cd "$work"
openssl req -x509 -newkey rsa:3072 -sha256 -days 2 -nodes -subj "/CN=wmanager test CA" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign" \
    -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey rsa:3072 -sha256 -nodes -subj "/CN=wmanager test signer" -keyout leaf.key -out leaf.csr 2>/dev/null
printf 'basicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=codeSigning\n' > leaf.ext
openssl x509 -req -in leaf.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -sha256 -extfile leaf.ext \
    -out leaf.pem 2>/dev/null
cat leaf.pem ca.pem > chain.pem # leaf first

for _ in $(seq 1 100); do [[ -s tsa/url ]] && break; sleep 0.1; done
[[ -s tsa/url ]] || { echo "::error::the test's timestamp service didn't start"; exit 1; }
osslsigncode sign -certs chain.pem -key leaf.key -h sha256 -in plain.exe -out signed.exe >/dev/null
osslsigncode sign -certs chain.pem -key leaf.key -h sha256 -ts "$(cat tsa/url)" -in plain.exe -out ts-signed.exe >/dev/null
check() {
    if ! osslsigncode verify -CAfile ca.pem -TSA-CAfile tsa/tsa.pem -in "$1" > "$1.verify" 2>&1; then
        echo "::error::the signature of $1 doesn't verify"
        cat "$1.verify"
        exit 1
    fi
    # the timestamped one's timestamp still there, and valid: osslsigncode's words for a timestamp differ between
    # versions ("The signature is timestamped" in 2.7, "Countersignatures: Timestamp time" later); the line of its
    # check, printed only when there is one, is the same
    if [[ $1 == ts-* ]] && ! grep -q 'Timestamp Server Signature verification: ok' "$1.verify"; then
        echo "::error::the timestamp of $1 is gone or doesn't verify"
        cat "$1.verify"
        exit 1
    fi
    echo "valid: $1"
}
for p in '' ts-; do
    check "${p}signed.exe"
    ./wmtrial settag "${p}signed.exe" "${p}tagged.exe" '{"server":"https://wm.example.com","token":"ci"}'
    check "${p}tagged.exe"
    ./wmtrial settag "${p}tagged.exe" "${p}retagged.exe" "$(head -c 30000 /dev/zero | tr '\0' 'c')"
    check "${p}retagged.exe"
    # The tagged exe reads its own tag only on Windows; here the tool reads it from the file.
    size1=$(stat -c %s "${p}tagged.exe")
    ./wmtrial settag "${p}retagged.exe" "${p}tagged-again.exe" '{"server":"https://wm.example.com","token":"ci"}'
    size2=$(stat -c %s "${p}tagged-again.exe")
    if [ "$size1" != "$size2" ]; then
        echo "::error::the same tag twice gives $size1 and $size2 bytes for ${p}tagged.exe: re-tagging grows the file"
        exit 1
    fi
    check "${p}tagged-again.exe"
done

# certtag.Signer, which wmanager-sign check-installer uses, takes osslsigncode's signature (RSA, a chain) and finds
# its signer, tagged or not; a byte changed in the code is refused
want=$(openssl x509 -in leaf.pem -outform DER | sha256sum | cut -c1-64)
for f in signed.exe tagged.exe tagged-again.exe ts-signed.exe ts-tagged.exe ts-tagged-again.exe; do
    got=$(./wmtrial signer "$f") || { echo "::error::certtag.Signer refused $f: $got"; exit 1; }
    if [ "$got" != "$want" ]; then
        echo "::error::certtag.Signer of $f gives $got, not the leaf's $want"
        exit 1
    fi
done
python3 -c 'import sys; b = bytearray(open(sys.argv[1], "rb").read()); b[1024] ^= 1; open(sys.argv[2], "wb").write(b)' signed.exe broken.exe
if ./wmtrial signer broken.exe >/dev/null 2>&1; then
    echo "::error::certtag.Signer took an exe changed after it was signed"
    exit 1
fi
echo "certtag: tags kept the signature valid (a timestamped one too), and Signer checks osslsigncode's signature"

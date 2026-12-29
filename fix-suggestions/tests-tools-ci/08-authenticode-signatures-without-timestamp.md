# sign-release.sh signs the programs without a timestamp: every released exe becomes invalid for Windows the day the certificate expires

- Severity: minor
- Confidence: confirmed (no timestamp is requested); the effect is Windows' documented Authenticode behaviour, not tried here
- Where: tools/sign-release.sh:113-114 (and the comment at :69)

## What is wrong
```bash
osslsigncode sign -certs "$cert" "${signcode[@]}" "${readpass[@]}" -h sha256 -n "$name" \
    -i "https://github.com/lechup/wmanager" -in "$in/$f" -out "$out/$f" >/dev/null || die "couldn't sign $f"
```
No `-ts <RFC 3161 URL>` (or `-t`) is given, so the signature carries no countersigned time. The script's own comment on the test certificate says what follows: "with no timestamp, Windows takes its signature as valid only as long as the certificate is". That holds for the real certificate too.

docs/releases.md plans "a self-signed certificate now, a bought one later". A bought code-signing certificate lives for about a year (the CA/Browser Forum's limit for new ones is 460 days since 2026). Every `wmanager-agent.exe` (and each company installer the server tags from it) and `wmanager-sign.exe` signed with it turns into "signature invalid / unknown publisher" at that date, including installers already handed out and still in use. With the self-signed 10-year certificate the same happens after 10 years, and a certificate replaced early (lost key) can't be told apart from one used after its time.

## How it fails
v2.3 is signed in March with an OV certificate valid until the next April. In May a company enrolls a new laptop with the installer it downloaded in March: Windows shows the publisher as unknown (or SmartScreen blocks it), although nothing changed in the file.

## How to fix
Ask for an RFC 3161 timestamp when the certificate is a publicly trusted one, and make it explicit when there is none:

```bash
ts=()
[[ -n ${WMANAGER_RELEASE_TIMESTAMP_URL:-} ]] && ts=(-ts "$WMANAGER_RELEASE_TIMESTAMP_URL")
osslsigncode sign -certs "$cert" "${signcode[@]}" "${readpass[@]}" -h sha256 "${ts[@]}" -n "$name" ...
```
Document the variable in docs/releases.md with the issuer's timestamp service, require it when the key is on a token (`pkcs11:`: a bought certificate), and print a warning line when signing without it. Signing happens after the byte-for-byte comparison, so the timestamp doesn't touch reproducibility. `tools/checkrelease` and `internal/certtag` should be checked against a timestamped exe (the countersignature is an unauthenticated attribute inside the same PKCS #7 blob the installer's tag sits next to).

## How to test
In `tests/ci/check-certtag.sh`: sign with `-ts` against a local RFC 3161 responder (`openssl ts -reply` behind a tiny HTTP handler, or osslsigncode's own test TSA), then run the same tag / re-tag / `wmtrial signer` checks on the timestamped exe; `osslsigncode verify` must print a timestamp and stay valid with `-time` set after the leaf certificate's end.

# check-release.sh: "a release over http is refused" passes for any failure, so it doesn't test the refusal

- Severity: minor
- Confidence: confirmed
- Where: tests/ci/check-release.sh:112-113; examples/selfhosted/selfhosted.sh:91 (and curl's `--proto` at :120)

## What is wrong
```bash
WMANAGER_RELEASES="http://example.com" ./selfhosted.sh agent > fetch.txt 2>&1 && fail "a release over http taken" ||
    ok "a release over http is refused"
```
The check only needs `selfhosted.sh agent` to exit non-zero. With the scheme check of selfhosted.sh:91 removed, the command still fails: `http://example.com/v0.0.0-ci/SHA256SUMS` doesn't exist (404, or no network on the runner), so the fetch dies with "couldn't fetch". The test prints `ok` either way. The same would be true if a real plain-http mirror were named: only then would the missing check show, and CI never tries that.

There are two guards in the script (`[[ $base == https://* || $base == file://* ]]` and curl's `--proto '=https,file'`), and the test distinguishes neither from an ordinary failed download.

## How it fails
Someone relaxes line 91 (say, to allow `http://localhost` for a trial) and by mistake lets every `http://` through. CI is green. A self-hoster with `WMANAGER_RELEASES=http://mirror.example` then fetches the agent and its `SHA256SUMS` over a connection anyone on the path can rewrite; the sums come over the same connection, so they prove nothing.

## How to fix
Assert the reason, and make the request one that would succeed if it were allowed:

```bash
# the same release, served over plain http from here: only the refusal can make this fail
python3 -m http.server -d "$work/releases" --bind 127.0.0.1 "$port" >/dev/null 2>&1 & srv=$!
rm -rf agent
if WMANAGER_RELEASES="http://127.0.0.1:$port" ./selfhosted.sh agent "$tag" > fetch.txt 2>&1; then
    fail "a release over http taken"
elif ! grep -q 'must be https://' fetch.txt || [[ -e agent/wmanager-agent.exe ]]; then
    fail "http refused for another reason: $(cat fetch.txt)"
else
    ok "a release over http is refused"
fi
kill "$srv"
```

## How to test
Delete line 91 of selfhosted.sh locally: the new check must fail (curl's `--proto` then refuses, but without the message), and after also dropping `--proto` it must fail with "a release over http taken". Today's check passes in both cases.

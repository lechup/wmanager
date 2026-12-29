#!/usr/bin/env bash
# CI: what the workflows run is named by fixed code: every action by its full commit (a tag can be moved to other
# code), with its version as a comment for people and Dependabot (.github/dependabot.yml), and no checkout keeps the
# token in .git/config (persist-credentials: false). The release's build job reads only; only the draft's job writes.
# Usage: tests/ci/check-pins.sh
set -euo pipefail

cd "$(dirname "$0")/../.."
failed=0
fail() { echo "FAIL  $*"; failed=$((failed + 1)); }
ok() { echo "ok    $*"; }

# uses: owner/name@<40 hex> # vX.Y.Z
bad=$(grep -nE '^\s*-?\s*uses:' .github/workflows/*.yml | grep -vE 'uses: [A-Za-z0-9._/-]+@[0-9a-f]{40} # v[0-9]+(\.[0-9]+)*$' || true)
[[ -z $bad ]] && ok "every action named by its commit, its version as a comment" || fail "actions not pinned by commit: $bad"
# Each checkout leaves no token behind: the line after it is "with:", and its block says persist-credentials: false
python3 - .github/workflows/*.yml <<'PY' && ok "no checkout keeps the token" || fail "a checkout keeps the token"
import re, sys
bad = []
for path in sys.argv[1:]:
    lines = open(path).read().split('\n')
    for i, line in enumerate(lines):
        if re.search(r'uses: actions/checkout@', line):
            indent = len(line) - len(line.lstrip(' -'))
            block = []
            for nxt in lines[i + 1:]:
                if nxt.strip() and len(nxt) - len(nxt.lstrip(' ')) < indent or nxt.lstrip().startswith('- '):
                    break
                block.append(nxt.strip())
            if 'persist-credentials: false' not in block:
                bad.append(f'{path}:{i + 1}')
if bad:
    print('\n'.join(bad))
    sys.exit(1)
PY
# release.yml: no write permission for the whole workflow, the build job's read only
python3 - .github/workflows/release.yml <<'PY' && ok "the release's build reads only, its draft's job writes" || fail "release.yml's permissions"
import sys
text = open(sys.argv[1]).read()
top, jobs = text.split('\njobs:\n', 1)
build, draft = jobs.split('\n  draft:\n', 1)
ok = 'permissions: {}' in top and 'contents: read' in build and 'contents: write' not in build \
    and 'contents: write' in draft and 'actions/checkout' not in draft
sys.exit(0 if ok else 1)
PY

if ((failed)); then
    echo "$failed checks failed"
    exit 1
fi
echo "All checks passed."

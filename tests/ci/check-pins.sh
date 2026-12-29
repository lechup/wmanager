#!/usr/bin/env bash
# CI: what the workflows run is named by fixed code: every action by its full commit (a tag can be moved to other
# code), with its version as a comment for people and Dependabot (.github/dependabot.yml), and no checkout keeps the
# token in .git/config (persist-credentials: false). The release's build job reads only; only the draft's job writes.
# And every image by its version and digest (tag@sha256:...): the Dockerfiles' FROM, the compose files' and the
# workflows' image:, the images the tests' scripts run; tools/release-image the same golang as server/Dockerfile.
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

# Images: tag@sha256:<64 hex>
python3 - <<'PY2' && ok "every image named by its version and digest" || fail "images not pinned by digest"
import re, subprocess, sys
files = subprocess.run(['git', 'ls-files'], capture_output=True, text=True, check=True).stdout.split()
pinned = re.compile(r'^[a-z0-9./_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$')
bad = []
for f in files:
    name = f.rsplit('/', 1)[-1]
    try:
        text = open(f, encoding='utf-8').read()
    except (UnicodeDecodeError, FileNotFoundError):
        continue
    lines = text.split('\n')
    if name.startswith('Dockerfile'):
        stages = set()
        for i, line in enumerate(lines, 1):
            m = re.match(r'^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?', line, re.I)
            if m:
                if m.group(1) not in stages and not pinned.match(m.group(1)):
                    bad.append(f'{f}:{i}: {line.strip()}')
                if m.group(2):
                    stages.add(m.group(2))
    elif re.search(r'(^|/)(docker-)?compose[^/]*\.ya?ml$', f) or f.startswith('.github/workflows/'):
        for i, line in enumerate(lines, 1):
            m = re.match(r'^\s*image:\s*(\S+)', line)
            if m and '${' not in m.group(1) and not pinned.match(m.group(1).strip('"\'')):
                bad.append(f'{f}:{i}: {line.strip()}')
    elif re.search(r'^(tests/ci/[^/]+\.sh|tools/[^/]+\.sh|agent/internal/e2e/[^/]+\.go)$', f):
        # the images the tests and tools run themselves
        known = r'(?:[a-z0-9.-]+\.[a-z]{2,}/)?(?:[a-z0-9-]+/)?(?:ubuntu|debian|alpine|golang|postgres|grafana|loki|caddy|samba|socat)'
        for i, line in enumerate(lines, 1):
            for m in re.finditer(r'(?<![\w/.:-])(' + known + r':[A-Za-z0-9._-]+(?:@sha256:[0-9a-f]+)?)', line):
                ref = m.group(1)
                if re.match(r'^postgres:\d+$', ref) and 'postgres:5432' in line:
                    continue  # an address, not an image
                if not pinned.match(ref):
                    bad.append(f'{f}:{i}: {ref}')
if bad:
    print('\n'.join(bad))
    sys.exit(1)
PY2
# The release's image and the server's build stage: the same Go and C toolchain
release=$(grep -v '^#' tools/release-image | head -1)
grep -qxF "FROM $release AS build" server/Dockerfile && ok "tools/release-image is server/Dockerfile's golang" ||
    fail "tools/release-image ($release) isn't server/Dockerfile's build image"

if ((failed)); then
    echo "$failed checks failed"
    exit 1
fi
echo "All checks passed."

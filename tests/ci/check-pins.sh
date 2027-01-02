#!/usr/bin/env bash
# CI: what the workflows run is named by fixed code: every action by its full commit (a tag can be moved to other
# code), with its version as a comment for people and Dependabot (.github/dependabot.yml), and no checkout keeps the
# token in .git/config (persist-credentials: false). The release's build job reads only; only the draft's job writes.
# And every image by its version and digest (tag@sha256:...): the Dockerfiles' FROM, the compose files' and the
# workflows' image:, the images the tests' scripts run and the older PostgreSQL of examples/selfhosted/selfhosted.sh;
# tools/release-image the same golang as server/Dockerfile.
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
    elif re.search(r'^(tests/ci/[^/]+\.sh|tools/[^/]+\.sh|agent/internal/e2e/[^/]+\.go|examples/selfhosted/selfhosted\.sh)$', f):
        # the images the tests and tools run themselves, and the older PostgreSQL the kit's script runs for a move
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
# The release's C packages (libfido2-dev) from the Debian snapshot tools/release-image names, never from the live
# mirrors, which move between CI's build and the maintainer's: every apt-get of build-release.sh after the image's
# own sources are removed and the snapshot's written, its update failing when any index fails
cpimage=$(sed -n 's/^cp-image=//p' tools/release-image)
[[ $cpimage =~ ^debian:[a-z]+@sha256:[0-9a-f]{64}$ ]] && ok "tools/release-image names the provider's image by its digest" ||
    fail "tools/release-image names no provider's image by its digest (cp-image=debian:<suite>@sha256:...)"
[[ $(grep -cE '^cp-inrelease=[0-9a-f]{64} [a-z-]+$' tools/release-image) == 3 ]] &&
    ok "tools/release-image names the snapshot's three InRelease hashes for the provider" ||
    fail "tools/release-image names no three InRelease hashes (cp-inrelease=<sha256> <suite>)"
snapshot=$(sed -n 's/^debian-snapshot=//p' tools/release-image)
[[ $snapshot =~ ^[0-9]{8}T[0-9]{6}Z$ ]] && ok "tools/release-image names a Debian snapshot ($snapshot)" ||
    fail "tools/release-image names no Debian snapshot (debian-snapshot=YYYYMMDDTHHMMSSZ)"
if out=$(python3 -I - tools/build-release.sh tools/build-cp.sh <<'PY3'
import re
import sys
bad = []
for path in sys.argv[1:]:   # the release's and its provider's (v1.5, 45b)
    removed = written = None
    for i, line in enumerate(open(path, encoding='utf-8'), 1):
        if removed is None and 'rm -f /etc/apt/sources.list.d/*.sources /etc/apt/sources.list.d/*.list' in line:
            removed = i
        if written is None and 'snapshot.debian.org/archive' in line and i > (removed or 1 << 30):
            written = i
        if re.search(r'\bapt(-get)?\b.*\b(install|update|upgrade)\b', line) and written is None:
            bad.append(f'{path}:{i}: {line.strip()}')
        # apt-get update exits 0 when only some indexes fail: a snapshot reached in part must stop the build too
        if re.search(r'\bapt(-get)?\b.*\bupdate\b', line) and 'APT::Update::Error-Mode=any' not in line:
            bad.append(f'{path}:{i}: an update without -o APT::Update::Error-Mode=any: {line.strip()}')
    if removed is None or written is None:
        bad.append(f'{path}: no snapshot.debian.org sources written over the image\'s own')
if bad:
    print('\n'.join(bad))
    sys.exit(1)
PY3
); then
    ok "the release's packages only from the Debian snapshot"
else
    fail "the release's packages from the live mirrors: $out"
fi

if ((failed)); then
    echo "$failed checks failed"
    exit 1
fi
echo "All checks passed."

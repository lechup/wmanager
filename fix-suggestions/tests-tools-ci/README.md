# tests/, tools/, examples/, CI and release workflows, the self-hosting kit

| File | Severity | Confidence | Title |
| --- | --- | --- | --- |
| [01](01-sign-release-publishes-unverified-draft-assets.md) | important | confirmed | sign-release.sh publishes draft assets it compared earlier but never re-uploads, and any extra asset in the draft |
| [02](02-kit-pins-two-year-old-public-images.md) | important | confirmed (versions) / plausible (which CVEs) | The kit serves a Grafana, Loki and Caddy of 2024 to the internet, and nothing ever moves the pins |
| [03](03-restore-swap-failure-leaves-server-down.md) | important | confirmed (flow) / plausible (frequency) | selfhosted.sh restore: a failure while swapping the databases leaves the server stopped, the fallback already dropped |
| [04](04-full-test-leaves-vm-and-containers-running.md) | minor | confirmed | The stage-8 full test can leave its 4 GB machine and containers running (stop registered after start; timeout and Ctrl-C run no cleanup) |
| [05](05-workflow-actions-by-tag-and-write-token-in-build.md) | minor | confirmed | Workflows name actions by a movable tag; the release job holds a write token through its build |
| [06](06-sign-release-trusts-origins-tag.md) | minor | confirmed | sign-release.sh signs whatever commit origin says the tag is; "tag on main" is checked only by the workflow the tag supplies |
| [07](07-release-build-installs-unpinned-apt-packages.md) | minor | plausible | The reproducible build installs libfido2-dev from the live Debian mirrors |
| [08](08-authenticode-signatures-without-timestamp.md) | minor | confirmed | The programs are signed without a timestamp: invalid for Windows once the certificate expires |
| [09](09-restore-test-passes-when-restore-does-nothing.md) | minor | confirmed | CI's restore check can't fail when restore restores nothing |
| [10](10-check-release-http-refusal-cannot-fail.md) | minor | confirmed | check-release.sh: "a release over http is refused" passes for any failure |
| [11](11-vm-sh-stale-pid-file.md) | minor | confirmed | vm.sh takes any process with a stale qemu.pid's number for the machine, and can kill it |
| [12](12-kit-backups-never-pruned.md) | minor | confirmed | The kit's backups pile up for good, while the docs' deletion promises count on them being replaced |
| [13](13-kit-containers-log-without-limit.md) | minor | plausible | The kit's containers log without a size limit |

Covered (read whole): `.github/workflows/release.yml` and `tests.yml`, `tools/build-release.sh`, `tools/sign-release.sh`, `tools/checkrelease`, `tools/oui`, `tools/release-image`, `examples/selfhosted/` (script, compose file, Caddyfile, Loki config, PostgreSQL role scripts), `server/Dockerfile` and `.dockerignore`, `tests/ci/*` (all five shell checks, the two PowerShell runners, the fake agent), `tests/vm/vm.sh` and `setup-ssh.ps1`, `tests/snmp/`, the skip conditions of the Go and Pester tests, `go.mod`; every shell script passes `bash -n`. Not covered: `agent/internal/e2e/full_test.go` and `vm_test.go` were read only around start-up, cleanup and the containers (not each assertion of their 2,700 lines); the 33 Pester test files' assertions; `tests/trials/` beyond a skim; `examples/grafana/` dashboards and rules (CI checks them against a real Loki); the dependencies' known vulnerabilities and the images' advisories (no network access; shellcheck is not installed here, and nothing was run: no Docker, VM or test suite).

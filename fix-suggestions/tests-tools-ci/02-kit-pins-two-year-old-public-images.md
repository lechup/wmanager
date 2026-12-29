# The self-hosting kit serves a Grafana, Loki and Caddy of 2024 to the internet, and nothing ever moves the pins

- Severity: important
- Confidence: confirmed (the versions and the missing update mechanism); plausible (which published vulnerabilities apply: no network access during this review)
- Where: examples/selfhosted/docker-compose.yml:22 (`caddy:2.8.4`), :40 (`grafana/loki:3.3.2`), :53 (`grafana/grafana:11.4.0`); tests/ci/check-grafana.sh:12-13 (the same two pins); .github/ (no dependabot/renovate configuration)

## What is wrong
The kit publishes Grafana on `https://$GRAFANA_DOMAIN` and Caddy on ports 80/443 of a public server. Their images are pinned by tag to releases from 2024 (Caddy 2.8.4: mid-2024; Grafana 11.4.0 and Loki 3.3.2: December 2024), about two years before this tree's date. PostgreSQL (`17.11`) and the Go image are current, so the pins are moved by hand and these three were not.

Grafana 11.4.0 predates several security releases of the 11.4 line (for example CVE-2025-4123, cross-site scripting through a client path traversal and open redirect, fixed in 11.4.x "+security" builds); Caddy 2.8.4 and Loki 3.3.2 predate their own later fixes. The exact list has to be read from the projects' advisories; what is confirmed here is that a self-hoster who follows docs/server.md gets a two-year-old internet-facing Grafana, and that the repository has no mechanism that would notice: CI runs `govulncheck` for the Go code only, and there is no Dependabot or Renovate configuration for `docker-compose.yml`, the Dockerfiles, `tools/release-image` or the workflow actions.

The tags are also mutable (no `@sha256:` digest), unlike `server/Dockerfile` and `tools/release-image`, which pin by digest.

## How it fails
A company installs the kit from a v2.0 release. Its Grafana login page (the admin account can read every company's logs and the server database's monitoring view) runs a version with publicly documented vulnerabilities from day one, and stays there until the maintainer happens to edit the compose file.

## How to fix
1. Move the three images to current supported releases, pinned as `image: grafana/grafana:<version>@sha256:<digest>` (the same form `server/Dockerfile` uses), in `docker-compose.yml` and in `tests/ci/check-grafana.sh` (better: have the script read the two image names from the compose file so they can't drift apart).
2. Add `.github/dependabot.yml` with the ecosystems `docker` (directories `/examples/selfhosted`, `/server`, `/tests/snmp`), `github-actions` and `gomod`, so a pull request appears when a pinned image, action or module has a newer release. `tools/release-image` is a plain file Dependabot doesn't read: keep it in step with `server/Dockerfile` by a CI check (`grep` that both name the same `golang:` line).
3. In docs/server.md, next to "After updating the kit", say that an update of the kit also updates these images (`docker compose pull && docker compose up -d --build`).

## How to test
`tests/ci/check-grafana.sh` and `tests/ci/check-selfhosted.sh` already run the kit end to end: they must pass with the new images (Grafana's provisioning and Loki's delete API are the parts most likely to move). Add a CI step failing when an `image:` line of the compose file has no `@sha256:`.

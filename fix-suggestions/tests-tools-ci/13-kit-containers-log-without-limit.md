# The kit's containers log to Docker's json-file without a size limit; the server writes a line for every request

- Severity: minor
- Confidence: plausible (the missing limit and the per-request line are confirmed; how fast a disk fills was not measured)
- Where: examples/selfhosted/docker-compose.yml (no `logging:` on any service); server/internal/web/web.go:487-488

## What is wrong
No service in the compose file sets `logging:`. Docker's default driver, `json-file`, keeps each container's output in one file that grows without limit unless the host's `daemon.json` says otherwise (the kit's docs don't ask for that).

`wmanager-server` logs one line per HTTP request (`s.Log.Info("request", "method", …, "address", …)`), and every agent polls the server around the clock; Caddy, Grafana, Loki and PostgreSQL add their own. The log files live under `/var/lib/docker`, usually the same filesystem as the volumes `postgres-data` and `loki-data`.

## How it fails
A server with a few hundred computers runs for a year. The `wmanager` container's log reaches tens of gigabytes; the disk fills; PostgreSQL can't write its WAL and stops, Loki refuses lines, and the panel is down until someone finds the file (`docker compose logs` on it is by then very slow too).

## How to fix
One anchor in docker-compose.yml, used by every service:

```yaml
x-logging: &logging
  driver: json-file
  options: {max-size: "20m", max-file: "5"}
services:
  caddy:
    logging: *logging
  ...
```
(or `driver: local`, which rotates by default). Mention in docs/server.md that the server's own log is kept only that long on the host and that the audit log, not this output, is the record.

## How to test
`docker compose config | grep -c max-size` equals the number of services (a line for tests/ci/check-selfhosted.sh); `docker inspect -f '{{.HostConfig.LogConfig}}' <the wmanager container>` shows the options after `up`.

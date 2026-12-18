# The SNMP tests' device

A container with net-snmp's agent, which `agent/internal/snmp`'s tests read (v1.4, part 38b): v2c, and v3 with
SHA-1 (no privacy), SHA-256 with AES-128 and SHA-512 with AES-256 (Blumenthal's key extension: Alpine's net-snmp
hasn't Reeder's, which only a real device checks); a printer's supplies; its own interfaces and disks. CI runs it
(`.github/workflows/tests.yml`); on a computer of your own, its free memory checked first:

```bash
repo=$(git rev-parse --show-toplevel)
docker build -t wmanager-e2e-snmp:test tests/snmp
docker run -d --rm --name wmanager-e2e-lan --label com.docker.compose.project.working_dir="$repo" wmanager-e2e-snmp:test
export WMANAGER_TEST_SNMP=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' wmanager-e2e-lan):161
go test ./agent/internal/snmp/
docker rm -f wmanager-e2e-lan
```

Without `WMANAGER_TEST_SNMP` the tests that read the device are skipped (on CI they fail). The container takes no
port of the host: the tests reach it at its address on Docker's network. It has the name of trial 43's router
(`tests/trials/v14-lan`), one of this project's: not while that trial runs.

# The stage-8 full test can leave its 4 GB virtual machine and its containers running: the stop is registered after the start, and a timeout or Ctrl-C runs no cleanup

- Severity: minor
- Confidence: confirmed
- Where: agent/internal/e2e/full_test.go:384-385; the test's `-timeout 14h` (full_test.go:68, docs/testing.md:109-110); cleanups at full_test.go:191-196, 263

## What is wrong
```go
run(root, vmEnv, vmsh, "start", vm, "4096")
t.Cleanup(func() { exec.Command(vmsh, "stop", vm).Run() })
```
`run` calls `t.Fatalf` when the command fails. `vm.sh start` starts QEMU first and only then waits for SSH (`wait_ready`), dying after `WM_VM_BOOT_MINUTES` (20) when Windows doesn't answer, or when a boot hangs twice. In that case QEMU is running, `run` fails the test, and the cleanup that stops the machine was never registered.

Second, the whole test relies on `t.Cleanup` (the kit's `docker compose down -v`, the `wmanager-e2e-*` containers, the machine). When the `go test -timeout` expires the test binary panics, and on Ctrl-C it is killed: in both cases no cleanup function runs. A run that hangs for 14 hours ends with the machine (4 GB), the kit (PostgreSQL, Loki, Grafana, Caddy, the server) and three test containers still up.

The host is a shared 16 GB computer whose rule is that test machines and temporary containers are shut down as soon as they are done (docs/testing.md describes the memory check for the same reason).

## How it fails
A busy host: Windows needs more than 20 minutes for the first boot after `revert clean`. `vm.sh start` exits 1, the test reports `FAIL`, the operator sees a failed test and assumes it cleaned up; QEMU keeps 4 GB until someone runs `vm.sh status`.

## How to fix
- Register the stop before the start (stopping a machine that isn't running is harmless: `cmd_stop` only stops swtpm and removes the pid file):
  ```go
  t.Cleanup(func() { exec.Command(vmsh, "stop", vm).Run() })
  run(root, vmEnv, vmsh, "start", vm, "4096")
  ```
- Fail before the panic, so cleanups run: read `t.Deadline()` once at the start and make the test's long waits (`waitRun`, `waitStep`, the polling loops) call `t.Fatalf("the test's time is up")` when less than, say, 20 minutes remain (the machine's stop may take 15).
- For Ctrl-C: catch `os.Interrupt`/`SIGTERM` with `signal.NotifyContext` in the test and `t.Fatal` from the waiting loops when the context ends; or document a wrapper (`tests/vm/full-test.sh`) whose `trap` runs `vm.sh stop <vm>`, `docker compose -p <project> down -v` and `docker rm -f wmanager-e2e-syslog wmanager-e2e-samba wmanager-e2e-lan` on any exit.

## How to test
Run the test with `WM_VM_BOOT_MINUTES=1` (the start then fails while QEMU runs) and check `tests/vm/vm.sh status` says `stopped` afterwards. Run it with `-timeout 5m` and check that it ends with `FAIL` (not `panic: test timed out`) and that `docker ps --filter name=wmanager-e2e` and `vm.sh status` show nothing left.

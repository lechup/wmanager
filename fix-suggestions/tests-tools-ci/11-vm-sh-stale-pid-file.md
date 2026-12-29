# vm.sh takes any live process with the pid of a stale qemu.pid for the machine, and can kill it

- Severity: minor
- Confidence: confirmed (the logic); the trigger needs a pid reused after a crash or reboot
- Where: tests/vm/vm.sh:96 (`running`), :399-413 (`cmd_stop`), :202-205 (`cmd_start`), :520/:535/:546 (snapshot, revert, forget)

## What is wrong
```bash
running() { [[ -f $dir/qemu.pid ]] && kill -0 "$(cat "$dir/qemu.pid")" 2>/dev/null; }
```
QEMU removes its pid file only on a clean exit. After the host crashes, loses power or is rebooted with the machine up (or QEMU is killed with `-9`), `qemu.pid` stays. From then on `running` is true whenever **any** process of this user has that number. The script never checks that the process is QEMU, let alone this machine's.

Consequences, all from that one test:
- `start`: "Machine pro is already running", then 20 minutes of `wait_ready` and an error; the machine can't be started until the file is removed by hand.
- `stop` (which the full test calls first when `status` says running, full_test.go:365-367): no SSH, no QMP, 15 minutes of waiting, then
  ```bash
  qmp '{"execute":"quit"}' >/dev/null 2>&1 || kill "$(cat "$dir/qemu.pid")" 2>/dev/null || true
  ```
  sends SIGTERM to the unrelated process, and if that survives the script ends with "qemu (pid N) is still running; stop it by hand (kill -9)", telling the person to kill it.
- `snapshot`, `revert`, `forget` refuse ("stop the machine before…").

On the shared computer the other processes of the same user are other projects' builds, databases' clients and sessions.

## How it fails
The laptop's battery runs out during a VM test. Next day pid 81234 belongs to another project's long import. `tests/vm/vm.sh stop pro` waits 15 minutes and terminates the import.

## How to fix
Make `running` check that the pid is this machine's QEMU (the script already starts it with `-name "wm-test-$1"` and a pid file path of its own):

```bash
running() {
    local pid
    [[ -f $dir/qemu.pid ]] && pid=$(cat "$dir/qemu.pid") && [[ $pid =~ ^[0-9]+$ ]] || return 1
    # this machine's QEMU, not whatever has the number now
    if tr '\0' '\n' < "/proc/$pid/cmdline" 2>/dev/null | grep -qxF -- "$dir/qemu.pid"; then return 0; fi
    rm -f "$dir/qemu.pid"   # stale: the process is gone or is something else
    return 1
}
```
(`-pidfile "$dir/qemu.pid"` is on QEMU's command line, so the path identifies both QEMU and the machine.) Do the same for `swtpm.pid` in `stop_swtpm` before `kill` (its command line holds `$dir/swtpm.sock`).

## How to test
With the machine stopped: `sleep 600 & echo $! > ~/vm/wmanager/pro/qemu.pid`, then `tests/vm/vm.sh status` must say `pro: stopped`, `vm.sh stop pro` must return at once, and the `sleep` must still be running.

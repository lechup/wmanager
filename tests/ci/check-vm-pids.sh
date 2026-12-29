#!/usr/bin/env bash
# CI: tests/vm/vm.sh takes a pid file left by a crash (a power cut, kill -9) for what it is. Its number now names
# another process of this user's (here a sleep): the machine is stopped, `stop` returns at once and kills nothing,
# the pid file is removed; a process whose command line names the pid file (QEMU's -pidfile) is the machine. No
# virtual machine starts: the machines' folder is a throwaway one (WM_VM_DIR).
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; rm -rf "$work"' EXIT
failed=0
ok() { echo "ok    $*"; }
fail() { echo "FAIL  $*"; failed=$((failed + 1)); }
vm() { WM_VM_DIR=$work timeout 60 "$root/tests/vm/vm.sh" "$@"; }

dir=$work/pro
mkdir -p "$dir" && touch "$dir/disk.qcow2"
sleep 600 & other=$!; pids+=("$other")
echo "$other" > "$dir/qemu.pid"
echo "$other" > "$dir/swtpm.pid"
if [[ $(vm status | grep '^pro:') == "pro: stopped" && ! -e $dir/qemu.pid ]]; then
    ok "a stale qemu.pid naming another process: stopped, the file removed"
else
    fail "a stale qemu.pid: $(vm status 2>&1)"
fi
echo "$other" > "$dir/qemu.pid"
start=$SECONDS
if vm stop pro > stop.txt 2>&1 && grep -q 'Machine pro stopped' stop.txt && (( SECONDS - start < 30 )) &&
    kill -0 "$other" 2>/dev/null && [[ ! -e $dir/qemu.pid && ! -e $dir/swtpm.pid ]]; then
    ok "stop with stale pid files returns at once, the process they name left running"
else
    fail "stop with stale pid files: $(cat stop.txt)"
fi
rm -f stop.txt
# The machine's own QEMU: its command line holds -pidfile <the file>
bash -c 'sleep 600; :' qemu-system-x86_64 -name wm-test-pro -pidfile "$dir/qemu.pid" & qemu=$!; pids+=("$qemu")
echo "$qemu" > "$dir/qemu.pid"
for _ in $(seq 1 50); do grep -qF -- "$dir/qemu.pid" "/proc/$qemu/cmdline" 2>/dev/null && break; sleep 0.1; done
[[ $(vm status | grep '^pro:') == "pro: running (SSH 2222)" && -e $dir/qemu.pid ]] &&
    ok "the machine's own QEMU is running" || fail "the machine's QEMU: $(vm status 2>&1)"
kill -0 "$other" 2>/dev/null && ok "nothing else killed" || fail "the other process was killed"

(( failed == 0 )) || { echo "$failed check(s) failed"; exit 1; }
echo "vm.sh: pid files checked against the process"

#!/usr/bin/env bash
# CI: tests/vm/vm.sh takes a pid file left by a crash (a power cut, kill -9) for what it is. Its number now names
# another process of this user's (here a sleep), or none: the machine is stopped, `stop` returns at once and kills
# nothing, the pid file is removed, nothing said about a missing /proc entry. A process whose command line names the
# pid file (QEMU's -pidfile) is the machine, also when the folder is spelled another way (a symlink, a slash at its
# end, a relative WM_VM_DIR). A qemu whose command line doesn't name it is not the machine's, and its pid file is
# never removed. No virtual machine starts: the machines' folder is a throwaway one (WM_VM_DIR).
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d)
pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; rm -rf "$work" "$work.link"' EXIT
failed=0
ok() { echo "ok    $*"; }
fail() { echo "FAIL  $*"; failed=$((failed + 1)); }
vm() { WM_VM_DIR=${vmdir:-$work} timeout 60 "$root/tests/vm/vm.sh" "$@"; }
pro() { vm status 2> "$work/status.err" | grep '^pro:'; }

dir=$work/pro
mkdir -p "$dir" && touch "$dir/disk.qcow2"
sleep 600 & other=$!; pids+=("$other")
echo "$other" > "$dir/qemu.pid"
echo "$other" > "$dir/swtpm.pid"
if [[ $(pro) == "pro: stopped" && ! -e $dir/qemu.pid ]]; then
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
# A pid nothing has any more: stopped, quietly
sleep 0 & dead=$!
wait "$dead"
echo "$dead" > "$dir/qemu.pid"
[[ $(pro) == "pro: stopped" && ! -e $dir/qemu.pid && ! -s $work/status.err ]] &&
    ok "a qemu.pid naming no process: stopped, the file removed, nothing said" ||
    fail "a qemu.pid naming no process: $(vm status 2>&1)"
# The machine's own QEMU: its command line holds -pidfile <the file>, spelled as at its start
# (a loop of short sleeps: its sleep, left when the loop is killed, ends within a second)
fake_qemu() {   # <the pid file as the command line spells it>
    bash -c 'while :; do sleep 1; done' qemu-system-x86_64 -name wm-test-pro -pidfile "$1" & qemu=$!; pids+=("$qemu")
    echo "$qemu" > "$dir/qemu.pid"
    for _ in $(seq 1 50); do grep -qF -- "$1" "/proc/$qemu/cmdline" 2>/dev/null && break; sleep 0.1; done
}
fake_qemu "$dir/qemu.pid"
[[ $(pro) == "pro: running (SSH 2222)" && -e $dir/qemu.pid ]] &&
    ok "the machine's own QEMU is running" || fail "the machine's QEMU: $(vm status 2>&1)"
[[ $(vmdir=$work/ pro) == "pro: running (SSH 2222)" && -e $dir/qemu.pid ]] &&
    ok "the same, with WM_VM_DIR ending in a slash" || fail "WM_VM_DIR with a slash: $(vmdir=$work/ vm status 2>&1)"
# A relative WM_VM_DIR: made absolute (the folder QEMU and swtpm are started with, which status names), so the
# machine's QEMU is still its own
relative=$(cd "$(dirname "$work")" && WM_VM_DIR=$(basename "$work") timeout 60 "$root/tests/vm/vm.sh" status 2>&1)
[[ $relative == "Machines in $(realpath -m -- "$work"):"$'\n'"pro: running (SSH 2222)"* && -e $dir/qemu.pid ]] &&
    ok "the same, with a relative WM_VM_DIR (made absolute)" || fail "a relative WM_VM_DIR: $relative"
kill "$qemu"
ln -s "$work" "$work.link"
fake_qemu "$work.link/pro/qemu.pid"
[[ $(pro) == "pro: running (SSH 2222)" && -e $dir/qemu.pid ]] &&
    ok "the machine's QEMU started through a symlink of the folder is running" ||
    fail "the machine's QEMU through a symlink: $(vm status 2>&1)"
kill "$qemu"
# A qemu that isn't this machine's (its command line names no such pid file): stopped, its pid file kept, said
# (a bash under QEMU's name: its process name is qemu's; sleep may be a multi-call program, which a name of its own
# doesn't run)
mkdir -p "$work/bin" && cp "$(command -v bash)" "$work/bin/qemu-system-x86_64"
"$work/bin/qemu-system-x86_64" -c 'while :; do sleep 1; done' & foreign=$!; pids+=("$foreign")
for _ in $(seq 1 50); do [[ $(cat "/proc/$foreign/comm" 2>/dev/null) == qemu* ]] && break; sleep 0.1; done
echo "$foreign" > "$dir/qemu.pid"
if [[ $(pro) == "pro: stopped" && $(cat "$dir/qemu.pid") == "$foreign" ]] && grep -q "names pid $foreign, a qemu" "$work/status.err" &&
    vm stop pro > stop.txt 2>&1 && [[ $(cat "$dir/qemu.pid") == "$foreign" ]] && kill -0 "$foreign"; then
    ok "a qemu that isn't this machine's: taken for stopped, its pid file kept, nothing killed"
else
    fail "a qemu that isn't this machine's: $(vm status 2>&1) $(cat stop.txt 2>/dev/null)"
fi
rm -f stop.txt
kill -0 "$other" 2>/dev/null && ok "nothing else killed" || fail "the other process was killed"

(( failed == 0 )) || { echo "$failed check(s) failed"; exit 1; }
echo "vm.sh: pid files checked against the process"

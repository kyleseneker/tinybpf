#!/usr/bin/env bash
# Execs a command with known arguments and checks that execsnoop reports its
# pid, parent pid, and argv, then that --uid filters in the kernel.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example execsnoop
LOG="${WORK}/execsnoop.log"

# run_execsnoop FLAGS... runs execsnoop with FLAGS and waits until it has attached.
run_execsnoop() {
  start execsnoop "${BUILD_DIR}/execsnoop" --object "${BUILD_DIR}/execsnoop.bpf.o" "$@"
  ready "${PID}" grep -q "PCOMM" "${LOG}"
}

run_execsnoop
# exec keeps the child's pid, and its parent is this script. Some 7.0 kernels run sys_enter tracepoint programs only
# on CPU 0 (LP#2170225).
spawn taskset -c 0 /bin/echo tinybpf-smoke one two >/dev/null
sleep 1
stop "${PID}"
WANT=" echo +${SPAWNED} +$$ +0 /bin/echo tinybpf-smoke one two$"
grep -Eq "${WANT}" "${LOG}" || fail "no line matching '${WANT}'"
pass "$(grep -E "${WANT}" "${LOG}")"

# The uid filter is a global variable set before load and checked in the kernel.
run_execsnoop --uid 65534
taskset -c 0 /bin/echo tinybpf-uid-root >/dev/null
taskset -c 0 setpriv --reuid=65534 --regid=65534 --clear-groups /bin/echo tinybpf-uid-nobody >/dev/null
sleep 1
stop "${PID}"
grep -q "tinybpf-uid-nobody" "${LOG}" || fail "no line for the exec by uid 65534"
if grep -q "tinybpf-uid-root" "${LOG}"; then
  fail "a line for the exec by root, with --uid 65534"
fi
pass "uid filter: $(grep "tinybpf-uid-nobody" "${LOG}")"

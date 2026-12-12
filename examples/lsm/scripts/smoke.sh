#!/usr/bin/env bash
# Checks that bpf() fails with EPERM while lsm runs and works again after it
# exits, and that the program reported the denial.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example lsm

# bpf_errno prints the errno of a bpf(BPF_PROG_GET_NEXT_ID) call, or 0 when it succeeds.
bpf_errno() {
  python3 -c 'import ctypes, platform
nr = {"x86_64": 321, "aarch64": 280}[platform.machine()]
libc = ctypes.CDLL(None, use_errno=True)
attr = ctypes.create_string_buffer(128)
print(0 if libc.syscall(nr, 11, attr, 128) >= 0 else ctypes.get_errno())'
}

trace_pipe
start lsm "${BUILD_DIR}/lsm" --object "${BUILD_DIR}/lsm.bpf.o"
ready "${PID}" grep -q "Successfully started" "${WORK}/lsm.log"
DENIED="$(bpf_errno)"
stop "${PID}"
AFTER="$(bpf_errno)"
sleep 0.5

[[ "${DENIED}" == 1 ]] || fail "bpf() while lsm ran returned errno ${DENIED}, want EPERM (1)"
[[ "${AFTER}" != 1 ]] || fail "bpf() still fails with EPERM after lsm exited"
grep -q "LSM: block bpf() worked" "${TRACE}" || fail "no denial in the trace pipe"
pass "bpf() failed with EPERM while lsm ran and returned errno ${AFTER} after"

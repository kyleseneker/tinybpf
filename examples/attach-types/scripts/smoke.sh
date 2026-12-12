#!/usr/bin/env bash
# Runs attach-types, checks that it printed the verifier log of each of its six
# programs, execs /bin/true from a known pid, and checks that each program
# reported that exec with its pid and path.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example attach-types
LOG="${WORK}/attach-types.log"
MESSAGES=(sys_execve kprobe_exec fentry_exec tp_execve tp_btf_exec raw_tp_exec)

# verifier_logs prints how many verifier logs the command printed: each program's ends with a "processed N insns"
# line, and they are printed once all six are attached.
verifier_logs() { grep -c '^processed [0-9]* insns' "${LOG}" || true; }
attached() { (( $(verifier_logs) >= ${#MESSAGES[@]} )); }

start attach-types "${BUILD_DIR}/attach-types" --object "${BUILD_DIR}/attach-types.bpf.o"
ready "${PID}" attached
(( $(verifier_logs) == ${#MESSAGES[@]} )) || fail "$(verifier_logs) verifier logs for ${#MESSAGES[@]} programs"

# Some 7.0 kernels run sys_enter tracepoint programs only on CPU 0 (LP#2170225).
spawn taskset -c 0 /bin/true
sleep 1
stop "${PID}"

for msg in "${MESSAGES[@]}"; do
  grep -Eq "^${SPAWNED} +0 +[^ ]+ +/bin/true +${msg}$" "${LOG}" || fail "no ${msg} event for pid ${SPAWNED} and /bin/true"
done
pass "each of the six programs reported the exec of /bin/true by pid ${SPAWNED}"

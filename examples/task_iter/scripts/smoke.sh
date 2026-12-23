#!/usr/bin/env bash
# Checks what task_iter reports of a sleeping process and of a kernel thread, for every task and for one process's.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example task_iter

start sleeper sleep 1000
SLEEPER="${PID}"
ready "${SLEEPER}" grep -q '(sleep) S' "/proc/${SLEEPER}/stat"
WANT="Task Info\. Pid: ${SLEEPER}\. Process Name: sleep\. Kernel Stack Len: [0-9]+\. State: INTERRUPTIBLE"

"${BUILD_DIR}/task_iter" --object "${OBJ}" >"${WORK}/all.log" 2>&1 || fail "task_iter failed"
grep -qxE "${WANT}" "${WORK}/all.log" || fail "no task of the process ${SLEEPER}, sleep"
grep -qE "Pid: 2\. Process Name: kthreadd\. " "${WORK}/all.log" || fail "no kthreadd"

"${BUILD_DIR}/task_iter" --object "${OBJ}" "${SLEEPER}" >"${WORK}/one.log" 2>&1 || fail "task_iter ${SLEEPER} failed"
[[ "$(wc -l <"${WORK}/one.log")" -eq 1 ]] || fail "not one task of the process ${SLEEPER}"
grep -qxE "${WANT}" "${WORK}/one.log" || fail "not the task of the process ${SLEEPER}, sleep"
pass "$(cat "${WORK}/one.log"), of $(wc -l <"${WORK}/all.log") tasks"

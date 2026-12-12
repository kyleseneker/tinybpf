#!/usr/bin/env bash
# Opens a file from a known pid and checks that the program found that pid's
# task with bpf_task_from_pid. On a kernel without that kfunc, loading the
# program must fail for it.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example tracer
LOG="${WORK}/tracer.log"

if ! grep -qa bpf_task_from_pid /sys/kernel/btf/vmlinux; then
  if "${BUILD_DIR}/tracer" --object "${BUILD_DIR}/task.bpf.o" >"${LOG}" 2>&1; then
    fail "tracer ran on a kernel without bpf_task_from_pid"
  fi
  grep -qF 'kfunc "bpf_task_from_pid": not supported' "${LOG}" || fail "tracer did not report the missing kfunc"
  pass "the kernel ($(uname -r)) has no bpf_task_from_pid, and loading the program failed for it"
  exit 0
fi

start tracer "${BUILD_DIR}/tracer" --object "${BUILD_DIR}/task.bpf.o"
ready "${PID}" grep -q "^attached fentry/do_sys_openat2" "${LOG}"
spawn cat /etc/hostname >/dev/null
sleep 1
stop "${PID}"

grep -Eq " pid=${SPAWNED} task_found=1$" "${LOG}" || fail "no event with task_found=1 for pid ${SPAWNED}"
pass "the program found the task of pid ${SPAWNED}, which opened /etc/hostname"

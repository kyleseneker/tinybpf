#!/usr/bin/env bash
# Runs minimal and checks the trace pipe for its lines: they must name its pid,
# which the loader sets before loading, and no other process's.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example minimal

trace_pipe
# Some 7.0 kernels run sys_enter tracepoint programs only on CPU 0 (LP#2170225).
start minimal taskset -c 0 "${BUILD_DIR}/minimal" --object "${BUILD_DIR}/minimal.bpf.o"
ready "${PID}" grep -q "Successfully started" "${WORK}/minimal.log"
# minimal writes a dot to stderr every second. The cat that copies the trace pipe writes too, and its writes, like
# every other process's, must not be printed.
sleep 3
stop "${PID}"

grep -q "BPF triggered from PID ${PID}\.$" "${TRACE}" || fail "no line for minimal's pid ${PID}"
OTHERS="$(grep "BPF triggered from PID" "${TRACE}" | grep -cv "BPF triggered from PID ${PID}\.$" || true)"
(( OTHERS == 0 )) || fail "${OTHERS} lines for pids other than minimal's ${PID}"
pass "$(grep -c "BPF triggered from PID ${PID}\.$" "${TRACE}") lines for minimal's pid ${PID}, and none for others"

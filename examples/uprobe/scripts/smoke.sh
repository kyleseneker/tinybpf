#!/usr/bin/env bash
# Checks uprobe's trace pipe output for the arguments and results of known
# calls, and that the traced Go process survives its return probes.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example uprobe

trace_pipe
start uprobe "${BUILD_DIR}/uprobe" --object "${BUILD_DIR}/uprobe.bpf.o"
# The command calls uprobedAdd(i, i+1) and uprobedSub(i*i, i) once a second from i = 0.
sleep 4
kill -0 "${PID}" 2>/dev/null || fail "the traced process exited"
stop "${PID}"

for line in \
  "uprobed_add ENTRY: a = 2, b = 3" \
  "uprobed_add EXIT: return = 5" \
  "uprobed_sub ENTRY: a = 4, b = 2" \
  "uprobed_sub EXIT: return = 2"; do
  grep -qF "${line}" "${TRACE}" || fail "no \"${line}\""
done
pass "the arguments and results of uprobedAdd(2, 3) and uprobedSub(4, 2)"

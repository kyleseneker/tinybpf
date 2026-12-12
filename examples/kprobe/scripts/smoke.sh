#!/usr/bin/env bash
# Checks kprobe's trace pipe output for unlinks whose pid, filename, and result
# are known: one that succeeds and one that fails with ENOENT.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example kprobe

trace_pipe
start kprobe "${BUILD_DIR}/kprobe" --object "${BUILD_DIR}/kprobe.bpf.o"
ready "${PID}" grep -q "Successfully started" "${WORK}/kprobe.log"

# exec keeps the child's pid, so the probes must report exactly these pids.
TARGET="${WORK}/target"
touch "${TARGET}"
spawn unlink "${TARGET}"
REMOVED=${SPAWNED}
spawn unlink "${TARGET}.missing" 2>/dev/null
MISSING=${SPAWNED}
sleep 1
stop "${PID}"

grep -qF "KPROBE ENTRY pid = ${REMOVED}, filename = ${TARGET}" "${TRACE}" ||
  fail "no entry for the unlink of ${TARGET} by pid ${REMOVED}"
grep -qE "KPROBE EXIT: pid = ${REMOVED}, ret = 0$" "${TRACE}" || fail "no exit with ret 0 for pid ${REMOVED}"
grep -qF "KPROBE ENTRY pid = ${MISSING}, filename = ${TARGET}.missing" "${TRACE}" ||
  fail "no entry for the unlink of ${TARGET}.missing by pid ${MISSING}"
grep -qE "KPROBE EXIT: pid = ${MISSING}, ret = -2$" "${TRACE}" || fail "no exit with -ENOENT for pid ${MISSING}"
pass "the entry and exit of the unlinks by pids ${REMOVED} (ret 0) and ${MISSING} (ret -2)"

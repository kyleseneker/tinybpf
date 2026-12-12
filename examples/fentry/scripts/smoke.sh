#!/usr/bin/env bash
# Checks fentry's trace pipe output for unlinks whose pid, filename, and result
# are known: one that succeeds and one that fails with ENOENT.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example fentry

trace_pipe
start fentry "${BUILD_DIR}/fentry" --object "${BUILD_DIR}/fentry.bpf.o"
ready "${PID}" grep -q "Successfully started" "${WORK}/fentry.log"

# exec keeps the child's pid, so the probes must report exactly these pids.
TARGET="${WORK}/target"
touch "${TARGET}"
spawn unlink "${TARGET}"
REMOVED=${SPAWNED}
spawn unlink "${TARGET}.missing" 2>/dev/null
MISSING=${SPAWNED}
sleep 1
stop "${PID}"

grep -qF "fentry: pid = ${REMOVED}, filename = ${TARGET}" "${TRACE}" ||
  fail "no fentry line for the unlink of ${TARGET} by pid ${REMOVED}"
grep -qF "fexit: pid = ${REMOVED}, filename = ${TARGET}, ret = 0" "${TRACE}" ||
  fail "no fexit line with ret 0 for pid ${REMOVED}"
grep -qF "fentry: pid = ${MISSING}, filename = ${TARGET}.missing" "${TRACE}" ||
  fail "no fentry line for the unlink of ${TARGET}.missing by pid ${MISSING}"
grep -qF "fexit: pid = ${MISSING}, filename = ${TARGET}.missing, ret = -2" "${TRACE}" ||
  fail "no fexit line with -ENOENT for pid ${MISSING}"
pass "the fentry and fexit of the unlinks by pids ${REMOVED} (ret 0) and ${MISSING} (ret -2)"

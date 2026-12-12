#!/usr/bin/env bash
# Records a workload that waits one second for a child that sleeps, then five
# times for children that sleep 50ms, and checks off_cpu's samples of the long
# waits and totals of the short ones, the children's included. A kernel before
# 5.11 has no task storage, so there off_cpu must fail to create its map.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example off_cpu
LOG="${WORK}/off_cpu.log"

if kernel_before 5.11; then
  if "${BUILD_DIR}/off_cpu" --object "${BUILD_DIR}/off_cpu.bpf.o" >"${LOG}" 2>&1; then
    fail "off_cpu ran on a kernel without task storage"
  fi
  grep -q "map tstamp: map create" "${LOG}" || fail "off_cpu did not fail to create its task storage map"
  pass "the kernel ($(uname -r)) has no task storage, and off_cpu failed to create its map"
  exit 0
fi

# The workload stops itself until off_cpu is recording it.
start workload sh -c 'kill -STOP $$; sleep 1; for i in 1 2 3 4 5; do sleep 0.05; done'
WORKLOAD=${PID}
stopped() { [[ "$(ps -o stat= -p "${WORKLOAD}")" == T* ]]; }
ready "${WORKLOAD}" stopped
start off_cpu "${BUILD_DIR}/off_cpu" --object "${BUILD_DIR}/off_cpu.bpf.o" -p "${WORKLOAD}" -t 300
ready "${PID}" grep -q "^TIME" "${LOG}"
kill -CONT "${WORKLOAD}"
wait "${WORKLOAD}" || fail "the workload exited with status $?"
sleep 0.2
stop "${PID}" INT

# Samples: TIME TGID PID OFF-CPU(ms) FRAMES. Totals: TGID PID STATE OFF-CPU(ms) FRAMES.
SAMPLES="$(awk '$1 ~ /^[0-9]+:[0-9]+:[0-9]+$/' "${LOG}")"
TOTALS="$(awk '$1 ~ /^[0-9]+$/ && NF == 5' "${LOG}")"

awk -v w="${WORKLOAD}" '$2 == w && $3 == w && $4 >= 950 && $5 >= 1 { f = 1 } END { exit !f }' <<<"${SAMPLES}" ||
  fail "no sample of at least 950ms, with a user stack, for the workload's one-second wait (pid ${WORKLOAD})"
awk -v w="${WORKLOAD}" '$2 != w && $4 >= 950 { f = 1 } END { exit !f }' <<<"${SAMPLES}" ||
  fail "no sample of at least 950ms for the child that slept one second"
pass "samples of the one-second waits"

awk -v w="${WORKLOAD}" '$1 == w && $3 == "S" && $4 >= 200 { f = 1 } END { exit !f }' <<<"${TOTALS}" ||
  fail "no total of at least 200ms for the workload's five 50ms waits (pid ${WORKLOAD})"
CHILDREN="$(awk -v w="${WORKLOAD}" '$1 != w && $3 == "S" && $4 >= 45' <<<"${TOTALS}" | wc -l)"
(( CHILDREN >= 5 )) || fail "${CHILDREN} totals of at least 45ms for the five children that slept 50ms"
pass "totals of the 50ms waits, the forked children's included"

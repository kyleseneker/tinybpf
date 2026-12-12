#!/usr/bin/env bash
# Records a workload that waits one second for a child that sleeps, then five
# times for children that sleep 50ms, and checks off_cpu's samples of the long
# waits and totals of the short ones, the children's included, and the cgroup
# they report: the workload's cgroup v2 cgroup, and then, with the perf_event
# controller moved to a cgroup v1 hierarchy, its cgroup there, which the program
# finds at the controller's index, a CO-RE enum value. A kernel before 5.11 has
# no task storage, so there off_cpu must fail to create its map.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example off_cpu
LOG="${WORK}/off_cpu.log"

if kernel_before 5.11; then
  if "${BUILD_DIR}/off_cpu" --object "${OBJ}" >"${LOG}" 2>&1; then
    fail "off_cpu ran on a kernel without task storage"
  fi
  grep -q "map tstamp: map create" "${LOG}" || fail "off_cpu did not fail to create its task storage map"
  pass "the kernel ($(uname -r)) has no task storage, and off_cpu failed to create its map"
  exit 0
fi

# The cgroups the check makes, and the v1 hierarchy it mounts, outside $WORK, are removed on exit, once the processes
# in them are killed.
CGROUPS=()
V1="$(mktemp -d)"
undo() {
  local dir
  cleanup
  for dir in "${CGROUPS[@]}"; do
    eventually rmdir "${dir}" 2>/dev/null || rmdir "${dir}"
  done
  if mountpoint -q "${V1}"; then
    umount "${V1}"
  fi
  rmdir "${V1}"
}
trap undo EXIT

# record CGROUP runs the workload in the cgroup directory CGROUP and records it, setting WORKLOAD to its pid, SAMPLES
# and TOTALS to what off_cpu reported, and CGROUP_ID to the cgroup's id, its directory's inode.
record() {
  mkdir "$1"
  CGROUPS+=("$1")
  CGROUP_ID="$(stat -c %i "$1")"
  # The workload stops itself until off_cpu is recording it.
  start workload sh -c 'kill -STOP $$; sleep 1; for i in 1 2 3 4 5; do sleep 0.05; done'
  WORKLOAD=${PID}
  ready "${WORKLOAD}" stopped
  echo "${WORKLOAD}" >"$1/cgroup.procs"
  start off_cpu "${BUILD_DIR}/off_cpu" --object "${OBJ}" -p "${WORKLOAD}" -t 300 -cgroup
  ready "${PID}" grep -q "^TIME" "${LOG}"
  kill -CONT "${WORKLOAD}"
  wait "${WORKLOAD}" || fail "the workload exited with status $?"
  sleep 0.2
  stop "${PID}" INT
  # Samples: TIME TGID PID OFF-CPU(ms) FRAMES CGROUP. Totals: TGID PID STATE OFF-CPU(ms) FRAMES CGROUP.
  SAMPLES="$(awk '$1 ~ /^[0-9]+:[0-9]+:[0-9]+$/' "${LOG}")"
  TOTALS="$(awk '$1 ~ /^[0-9]+$/ && NF == 6' "${LOG}")"
}
stopped() { [[ "$(ps -o stat= -p "${WORKLOAD}")" == T* ]]; }

# in_cgroup WHAT checks that every sample and total, the workload's and its children's, reports their cgroup, WHAT.
in_cgroup() {
  printf '%s\n%s\n' "${SAMPLES}" "${TOTALS}" | awk -v id="${CGROUP_ID}" 'NF && $NF != id { exit 1 }' ||
    fail "a sample or total reports a cgroup other than ${CGROUP_ID}, the workload's $1"
  pass "the samples and totals report the workload's $1"
}

record "$(cgroup2)/tinybpf-off_cpu"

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
in_cgroup "cgroup v2 cgroup"

# perf_event, which cgroup v2 enables everywhere implicitly, moves to a v1 hierarchy mounted with it, and back once
# that is unmounted.
mount -t cgroup -o perf_event none "${V1}" || fail "can't mount a cgroup v1 hierarchy with the perf_event controller"
record "${V1}/tinybpf-off_cpu"
awk -v w="${WORKLOAD}" '$2 == w && $4 >= 950 { f = 1 } END { exit !f }' <<<"${SAMPLES}" ||
  fail "no sample of at least 950ms for the workload's one-second wait (pid ${WORKLOAD}) in the v1 cgroup"
in_cgroup "perf_event cgroup v1 cgroup"

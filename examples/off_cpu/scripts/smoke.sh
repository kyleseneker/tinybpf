#!/usr/bin/env bash
# Records a workload that waits one second for a child that sleeps, then five
# times for children that sleep 50ms, and checks off_cpu's samples of the long
# waits and totals of the short ones, the children's included.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
EXAMPLE_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
BUILD_DIR="${EXAMPLE_DIR}/build"
LOG_FILE="${BUILD_DIR}/off_cpu.log"

if [[ "${EUID}" -ne 0 ]]; then
  echo "smoke test needs root privileges" >&2
  exit 1
fi

"${SCRIPT_DIR}/build.sh"
(cd "${EXAMPLE_DIR}" && go build -o "${BUILD_DIR}/off_cpu" ./cmd/off_cpu)

# The workload stops itself until off_cpu is recording it.
sh -c 'kill -STOP $$; sleep 1; for i in 1 2 3 4 5; do sleep 0.05; done' &
WORK=$!
TRACER_PID=""
trap 'kill -CONT "${WORK}" 2>/dev/null || true; kill "${TRACER_PID}" >/dev/null 2>&1 || true' EXIT
for _ in $(seq 1 50); do
  [[ "$(ps -o stat= -p "${WORK}" 2>/dev/null)" == T* ]] && break
  sleep 0.1
done

"${BUILD_DIR}/off_cpu" --object "${BUILD_DIR}/off_cpu.bpf.o" -p "${WORK}" -t 300 >"${LOG_FILE}" 2>&1 &
TRACER_PID=$!
for _ in $(seq 1 100); do
  grep -q "^TIME" "${LOG_FILE}" 2>/dev/null && break
  kill -0 "${TRACER_PID}" 2>/dev/null || break
  sleep 0.1
done

kill -CONT "${WORK}"
wait "${WORK}"
sleep 0.2
kill -INT "${TRACER_PID}" && wait "${TRACER_PID}" 2>/dev/null || true

fail() {
  echo "smoke failed: $1" >&2
  echo "--- off_cpu output ---" >&2
  sed -n '1,60p' "${LOG_FILE}" >&2
  exit 1
}

# Samples: TIME TGID PID OFF-CPU(ms) FRAMES. Totals: TGID PID STATE OFF-CPU(ms) FRAMES.
SAMPLES="$(awk '$1 ~ /^[0-9]+:[0-9]+:[0-9]+$/' "${LOG_FILE}")"
TOTALS="$(awk '$1 ~ /^[0-9]+$/ && NF == 5' "${LOG_FILE}")"

echo "${SAMPLES}" | awk -v w="${WORK}" '$2 == w && $3 == w && $4 >= 950 && $5 >= 1 { f = 1 } END { exit !f }' ||
  fail "no sample of at least 950ms, with a user stack, for the workload's one-second wait (pid ${WORK})"
echo "${SAMPLES}" | awk -v w="${WORK}" '$2 != w && $4 >= 950 { f = 1 } END { exit !f }' ||
  fail "no sample of at least 950ms for the child that slept one second"
echo "smoke passed: samples of the one-second waits"

echo "${TOTALS}" | awk -v w="${WORK}" '$1 == w && $3 == "S" && $4 >= 200 { f = 1 } END { exit !f }' ||
  fail "no total of at least 200ms for the workload's five 50ms waits (pid ${WORK})"
CHILDREN="$(echo "${TOTALS}" | awk -v w="${WORK}" '$1 != w && $3 == "S" && $4 >= 45' | wc -l)"
(( CHILDREN >= 5 )) || fail "${CHILDREN} totals of at least 45ms for the five children that slept 50ms"
echo "smoke passed: totals of the 50ms waits, the forked children's included"

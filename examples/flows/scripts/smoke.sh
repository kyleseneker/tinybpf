#!/usr/bin/env bash
# Sends one UDP flow over loopback from several CPUs at once while flows reads and empties its flow map every 50ms,
# as OBI's concurrent flow count test does, and checks that the CPUs raced to insert the flow, that flows counted no
# packet twice and lost almost none, and that the qdisc it created is removed on exit.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
EXAMPLE_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
BUILD_DIR="${EXAMPLE_DIR}/build"
LOG_FILE="${BUILD_DIR}/flows.log"
SEND_LOG="${BUILD_DIR}/send.log"

if [[ "${EUID}" -ne 0 ]]; then
  echo "smoke test needs root privileges" >&2
  exit 1
fi

"${SCRIPT_DIR}/build.sh"
(cd "${EXAMPLE_DIR}" && go build -o "${BUILD_DIR}/flows" ./cmd/flows && go build -o "${BUILD_DIR}/send" ./cmd/send)

# Start from no qdisc on lo, to check that the one flows creates is removed.
tc qdisc del dev lo clsact 2>/dev/null || true

# Egress alone, as in OBI's test: each packet is counted once, as it is sent.
"${BUILD_DIR}/flows" --object "${BUILD_DIR}/flows.bpf.o" -direction egress -i 50ms >"${LOG_FILE}" 2>&1 &
FLOWS_PID=$!
trap 'kill "${FLOWS_PID}" >/dev/null 2>&1 || true' EXIT

fail() {
  echo "smoke failed: $1" >&2
  echo "--- send output ---" >&2
  cat "${SEND_LOG}" >&2 2>/dev/null || true
  echo "--- flows output ---" >&2
  sed -n '1,10p' "${LOG_FILE}" >&2
  tail -5 "${LOG_FILE}" >&2
  exit 1
}

for _ in $(seq 1 100); do
  grep -q "^TIME" "${LOG_FILE}" 2>/dev/null && break
  kill -0 "${FLOWS_PID}" 2>/dev/null || fail "flows exited"
  sleep 0.1
done

"${BUILD_DIR}/send" -for 3s >"${SEND_LOG}" 2>&1 || fail "send failed"
sleep 0.2
kill -INT "${FLOWS_PID}"
wait "${FLOWS_PID}" || fail "flows exited with status $?"

# sent N packets of S bytes from C CPUs: SRC -> DST
read -r SENT SIZE CPUS SRC DST < <(awk '/^sent/ { print $2, $5, $8, $10, $12 }' "${SEND_LOG}")
[[ -n "${SENT:-}" ]] || fail "send printed no count"
(( CPUS >= 2 )) || fail "send ran on ${CPUS} CPU; the flow must reach the programs on two at once"

# Flows: TIME PROTO SRC DST DIR INIT PACKETS BYTES FLAGS, a row for each read that found the flow.
read -r PACKETS BYTES < <(awk -v s="${SRC}" -v d="${DST}" '$2 == "UDP" && $3 == s && $4 == d { p += $7; b += $8 }
  END { print p + 0, b + 0 }' "${LOG_FILE}")
COLLISIONS="$(awk '/^packets:/ { print $6 }' "${LOG_FILE}")"
[[ -n "${COLLISIONS}" ]] || fail "flows printed no packet counts"

# A packet the programs add between the read's copy of the flow and its deletion is lost: a few hundredths of a
# percent at most, as OBI's test allows for its batch reader.
within() { awk -v got="$1" -v want="$2" 'BEGIN { exit !(got <= want && got >= want * 0.995) }'; }
(( COLLISIONS > 0 )) || fail "no packet lost the race to insert its flow"
within "${PACKETS}" "${SENT}" || fail "counted ${PACKETS} packets of ${SENT} sent"
within "${BYTES}" "$((SENT * SIZE))" || fail "counted ${BYTES} bytes of $((SENT * SIZE)) sent"
if tc qdisc show dev lo | grep -q clsact; then
  fail "the clsact qdisc flows created is still on lo"
fi
echo "smoke passed: ${CPUS} CPUs sent ${SENT} packets; flows counted ${PACKETS} packets and ${BYTES} bytes, with ${COLLISIONS} insertion collisions"

#!/usr/bin/env bash
# Sends one UDP flow over loopback from several CPUs at once while flows reads and empties its flow map every 50ms,
# as OBI's concurrent flow count test does, and checks that the CPUs raced to insert the flow, that flows counted no
# packet twice and lost almost none, and that the qdisc it created is removed on exit.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example flows send
LOG="${WORK}/flows.log"
SENT_LOG="${WORK}/send.log"

loopback
# Start from no qdisc on lo, to check that the one flows creates is removed.
tc qdisc del dev lo clsact 2>/dev/null || true
# Egress alone, as in OBI's test: each packet is counted once, as it is sent.
start flows "${BUILD_DIR}/flows" --object "${BUILD_DIR}/flows.bpf.o" -direction egress -i 50ms
ready "${PID}" grep -q "^TIME" "${LOG}"
"${BUILD_DIR}/send" -for 3s >"${SENT_LOG}" 2>&1 || fail "send failed"
sleep 0.2
stop "${PID}" INT

# sent N packets of S bytes from C CPUs: SRC -> DST
grep -q '^sent' "${SENT_LOG}" || fail "send printed no count"
read -r SENT SIZE CPUS SRC DST < <(awk '/^sent/ { print $2, $5, $8, $10, $12 }' "${SENT_LOG}")
(( CPUS >= 2 )) || fail "send ran on ${CPUS} CPU; the flow must reach the programs on two at once"

# Flows: TIME PROTO SRC DST DIR INIT PACKETS BYTES FLAGS, a row for each read that found the flow.
read -r PACKETS BYTES < <(awk -v s="${SRC}" -v d="${DST}" '$2 == "UDP" && $3 == s && $4 == d { p += $7; b += $8 }
  END { print p + 0, b + 0 }' "${LOG}")
grep -q '^packets:' "${LOG}" || fail "flows printed no packet counts"
COLLISIONS="$(awk '/^packets:/ { print $6 }' "${LOG}")"

# A packet the programs add between the read's copy of the flow and its deletion is lost: a few hundredths of a
# percent at most, as OBI's test allows for its batch reader.
within() { awk -v got="$1" -v want="$2" 'BEGIN { exit !(got <= want && got >= want * 0.995) }'; }
(( COLLISIONS > 0 )) || fail "no packet lost the race to insert its flow"
within "${PACKETS}" "${SENT}" || fail "counted ${PACKETS} packets of ${SENT} sent"
within "${BYTES}" "$((SENT * SIZE))" || fail "counted ${BYTES} bytes of $((SENT * SIZE)) sent"
if grep -q clsact <<<"$(tc qdisc show dev lo)"; then
  fail "the clsact qdisc flows created is still on lo"
fi
pass "${CPUS} CPUs sent ${SENT} packets; flows counted ${PACKETS} packets and ${BYTES} bytes, with ${COLLISIONS} insertion collisions"

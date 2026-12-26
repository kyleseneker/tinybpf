#!/usr/bin/env bash
# Runs the program's tests, then attaches xdp to the loopback interface, pings
# it, and checks that the map counts both the echo requests and the replies
# from 127.0.0.1, and that the program is detached on exit.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example xdp
LOG="${WORK}/xdp.log"
PINGS=3

program_tests

loopback
start xdp "${BUILD_DIR}/xdp" --object "${OBJ}" lo
ready "${PID}" grep -q "Attached XDP program" "${LOG}"
grep -q "xdp" <<<"$(ip link show dev lo)" || fail "no XDP program on lo"

# Each ping is an echo request and an echo reply, both from 127.0.0.1.
ping -c "${PINGS}" -i 0.2 -W 1 127.0.0.1 >/dev/null
sleep 1.5
stop "${PID}"

grep -Eq '^\s+127\.0\.0\.1 => [0-9]+$' "${LOG}" || fail "no count for 127.0.0.1"
count="$(grep -E '^\s+127\.0\.0\.1 => [0-9]+$' "${LOG}" | tail -1 | awk '{print $3}')"
(( count >= 2 * PINGS )) || fail "127.0.0.1 counted ${count} packets, want at least $((2 * PINGS))"
if grep -q "xdp" <<<"$(ip link show dev lo)"; then
  fail "the XDP program is still attached to lo"
fi
pass "127.0.0.1 => ${count} after ${PINGS} pings, and the program detached on exit"

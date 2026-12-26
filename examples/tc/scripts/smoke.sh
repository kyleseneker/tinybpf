#!/usr/bin/env bash
# Runs the program's tests, then checks tc's trace pipe output for loopback
# pings, whose IPv4 total length and TTL are known, and that the qdisc it
# created is removed on exit.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example tc

program_tests

loopback
# The C version leaves a qdisc it did not create, so start from none to check that its own is removed.
tc qdisc del dev lo clsact 2>/dev/null || true
trace_pipe
start tc "${BUILD_DIR}/tc" --object "${OBJ}"
ready "${PID}" grep -q "Successfully started" "${WORK}/tc.log"
grep -q "tc_ingress" <<<"$(tc filter show dev lo ingress)" || fail "no tc_ingress filter on lo ingress"

# A default ping is 56 bytes of data in an 8-byte ICMP header in a 20-byte IPv4 header, with TTL 64.
ping -c 3 -i 0.2 -W 1 127.0.0.1 >/dev/null
sleep 1
stop "${PID}"

grep -q "Got IP packet: tot_len: 84, ttl: 64$" "${TRACE}" || fail "no line for a loopback ping"
if grep -q clsact <<<"$(tc qdisc show dev lo)"; then
  fail "the clsact qdisc tc created is still on lo"
fi
pass "the total length and TTL of loopback pings, and the qdisc removed on exit"

#!/usr/bin/env bash
# Attaches rdns to the loopback interface, sends DNS responses from port 53 over
# IPv4 and IPv6 and a DNS query, and checks that rdns prints the host and
# addresses of each response, which only the program dns_response_tracker tail
# calls sends, and not the query, and that the program is detached on exit.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example rdns respond
LOG="${WORK}/rdns.log"

loopback
start rdns "${BUILD_DIR}/rdns" --object "${BUILD_DIR}/rdns.bpf.o" -iface lo
ready "${PID}" grep -q "^TIME" "${LOG}"
grep -q "xdp" <<<"$(ip link show dev lo)" || fail "no XDP program on lo"

{
  "${BUILD_DIR}/respond" -query -name query.tinybpf.test -a 192.0.2.9 -to 127.0.0.1:5353
  "${BUILD_DIR}/respond" -name v4.tinybpf.test -a 192.0.2.1,192.0.2.2 -to 127.0.0.1:5353
  "${BUILD_DIR}/respond" -name v6.tinybpf.test -a 192.0.2.3 -to '[::1]:5353'
} >"${WORK}/respond.log" 2>&1 || fail "respond failed"
sleep 0.5
stop "${PID}"

grep -qE ' v4\.tinybpf\.test +192\.0\.2\.1,192\.0\.2\.2$' "${LOG}" || fail "no line for the response over IPv4"
grep -qE ' v6\.tinybpf\.test +192\.0\.2\.3$' "${LOG}" || fail "no line for the response over IPv6"
if grep -q "query.tinybpf.test" "${LOG}"; then
  fail "rdns printed the query"
fi
if grep -q "xdp" <<<"$(ip link show dev lo)"; then
  fail "the XDP program is still attached to lo"
fi
pass "rdns printed the responses over IPv4 and IPv6, and not the query, and detached on exit"

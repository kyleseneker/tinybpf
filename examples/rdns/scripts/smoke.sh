#!/usr/bin/env bash
# Attaches rdns to the loopback interface, sends DNS responses from port 53 over
# IPv4 and IPv6 and a DNS query, and checks that rdns prints the host and
# addresses of each response, which only the program dns_response_tracker tail
# calls sends, and not the query, and that the program is detached on exit.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
EXAMPLE_DIR="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
BUILD_DIR="${EXAMPLE_DIR}/build"
LOG_FILE="${BUILD_DIR}/rdns.log"

if [[ "${EUID}" -ne 0 ]]; then
  echo "smoke test needs root privileges" >&2
  exit 1
fi

"${SCRIPT_DIR}/build.sh"
(cd "${EXAMPLE_DIR}" && go build -o "${BUILD_DIR}/rdns" ./cmd/rdns && go build -o "${BUILD_DIR}/respond" ./cmd/respond)

"${BUILD_DIR}/rdns" --object "${BUILD_DIR}/rdns.bpf.o" -iface lo >"${LOG_FILE}" 2>&1 &
RDNS_PID=$!
trap 'kill "${RDNS_PID}" >/dev/null 2>&1 || true' EXIT

fail() {
  echo "smoke failed: $1" >&2
  echo "--- rdns output ---" >&2
  tail -20 "${LOG_FILE}" >&2
  exit 1
}

for _ in $(seq 1 100); do
  grep -q "^TIME" "${LOG_FILE}" 2>/dev/null && break
  kill -0 "${RDNS_PID}" 2>/dev/null || fail "rdns exited"
  sleep 0.1
done
ip link show dev lo | grep -q "xdp" || fail "no XDP program on lo"

"${BUILD_DIR}/respond" -query -name query.tinybpf.test -a 192.0.2.9 -to 127.0.0.1:5353
"${BUILD_DIR}/respond" -name v4.tinybpf.test -a 192.0.2.1,192.0.2.2 -to 127.0.0.1:5353
"${BUILD_DIR}/respond" -name v6.tinybpf.test -a 192.0.2.3 -to '[::1]:5353'
sleep 0.5
kill "${RDNS_PID}"
wait "${RDNS_PID}" || fail "rdns exited with status $?"

grep -qE ' v4\.tinybpf\.test +192\.0\.2\.1,192\.0\.2\.2$' "${LOG_FILE}" || fail "no line for the response over IPv4"
grep -qE ' v6\.tinybpf\.test +192\.0\.2\.3$' "${LOG_FILE}" || fail "no line for the response over IPv6"
if grep -q "query.tinybpf.test" "${LOG_FILE}"; then
  fail "rdns printed the query"
fi
if ip link show dev lo | grep -q "xdp"; then
  fail "the XDP program is still attached to lo"
fi
echo "smoke passed: rdns printed the responses over IPv4 and IPv6, and not the query"

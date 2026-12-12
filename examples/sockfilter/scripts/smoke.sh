#!/usr/bin/env bash
# Checks sockfilter's report of a UDP datagram between known loopback ports.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example sockfilter
LOG="${WORK}/sockfilter.log"
WANT=$'interface: lo\tprotocol: UDP\t127.0.0.1:40001(src) -> 127.0.0.1:40002(dst)'

# reported sends a UDP datagram from 127.0.0.1:40001 to 127.0.0.1:40002, and succeeds if sockfilter has reported one.
reported() {
  python3 -c 'import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 40001))
s.sendto(b"tinybpf", ("127.0.0.1", 40002))'
  grep -qxF "${WANT}" "${LOG}"
}

loopback
start sockfilter "${BUILD_DIR}/sockfilter" --object "${BUILD_DIR}/sockfilter.bpf.o" -i lo
# The command prints nothing until a packet arrives, so send until it reports one.
ready "${PID}" reported
stop "${PID}"
pass "$(grep -m1 -xF "${WANT}" "${LOG}")"

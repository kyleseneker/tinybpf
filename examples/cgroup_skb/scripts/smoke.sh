#!/usr/bin/env bash
# Attaches cgroup_skb to the cgroup v2 root, pings the loopback address, and
# checks that the packet count grows by at least the echo requests sent, and
# that the program is detached on exit.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example cgroup_skb
PINGS=5

# count prints the last packet count the command reported.
count() { grep -oE 'number of packets: [0-9]+' "${WORK}/cgroup_skb.log" | tail -1 | awk '{print $4}'; }
counted() { [[ -n "$(count)" ]]; }

loopback
CGROUP="$(cgroup2)"
start cgroup_skb "${BUILD_DIR}/cgroup_skb" --object "${BUILD_DIR}/cgroup_skb.bpf.o"
ready "${PID}" counted
before="$(count)"
grep -q "count_egress_packets" <<<"$(bpftool cgroup show "${CGROUP}")" || fail "no program on ${CGROUP}"

# Each echo request is an egress packet from ping's socket.
ping -c "${PINGS}" -i 0.2 -W 1 127.0.0.1 >/dev/null
sleep 1.5
after="$(count)"
stop "${PID}"

(( after - before >= PINGS )) || fail "count grew from ${before} to ${after}, want at least ${PINGS} more"
if grep -q "count_egress_packets" <<<"$(bpftool cgroup show "${CGROUP}")"; then
  fail "the program is still attached to ${CGROUP}"
fi
pass "count grew from ${before} to ${after} across ${PINGS} pings, and the program detached on exit"

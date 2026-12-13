#!/usr/bin/env bash
# Binds sockets with each option bindsnoop reports, over IPv4 and IPv6, and one
# to a port in use, and checks each line bindsnoop prints: the options, read from
# inet_sock's bit fields before 6.6 and from its inet_flags since, the bound
# device, the protocol, a bit field before 5.6, and the address. Then it checks
# that --failed, --ports, --pid, and --cgroup filter in the kernel.
set -euo pipefail
source "$(dirname -- "${BASH_SOURCE[0]}")/../../../scripts/lib.sh"
example bindsnoop
LOG="${WORK}/bindsnoop.log"

# The cgroup the check makes, outside $WORK, is removed on exit, once the process in it has exited.
CGROUP=""
undo() {
  cleanup
  if [[ -n "${CGROUP}" ]]; then
    eventually rmdir "${CGROUP}" 2>/dev/null || rmdir "${CGROUP}"
  fi
}
trap undo EXIT

# binds PORT binds, in one process: a TCP socket with SO_REUSEADDR and SO_REUSEPORT to 127.0.0.1:PORT; a UDP socket
# with IP_FREEBIND, IP_TRANSPARENT, and IP_BIND_ADDRESS_NO_PORT to 127.0.0.1:PORT+1; a TCP socket bound to device lo
# to [::1]:PORT+2; and a TCP socket to 127.0.0.1:PORT again, which fails with EADDRINUSE.
binds() {
  python3 - "$1" <<'EOF'
import errno, socket, sys
port = int(sys.argv[1])
reuse = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
reuse.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
reuse.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
reuse.bind(("127.0.0.1", port))
reuse.listen()
ip = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for option in (15, 19, 24):  # IP_FREEBIND, IP_TRANSPARENT, IP_BIND_ADDRESS_NO_PORT
    ip.setsockopt(socket.SOL_IP, option, 1)
ip.bind(("127.0.0.1", port + 1))
v6 = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
v6.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, b"lo")
v6.bind(("::1", port + 2))
try:
    socket.socket(socket.AF_INET, socket.SOCK_STREAM).bind(("127.0.0.1", port))
    sys.exit("the bind to a port in use succeeded")
except OSError as e:
    if e.errno != errno.EADDRINUSE:
        raise
EOF
}

# bind_tcp PORT binds a TCP socket to 127.0.0.1:PORT.
bind_tcp() {
  python3 -c 'import socket, sys; socket.socket().bind(("127.0.0.1", int(sys.argv[1])))' "$1"
}

# run_bindsnoop FLAGS... runs bindsnoop with FLAGS and waits until it has attached.
run_bindsnoop() {
  start bindsnoop "${BUILD_DIR}/bindsnoop" --object "${OBJ}" "$@"
  ready "${PID}" grep -q "PROTO" "${LOG}"
}

# reported COMM RET PROTO OPTS IF PORT ADDR succeeds if bindsnoop printed a line with these columns after PID, and
# after the time if it printed one.
reported() {
  awk -v want="$*" '{
    line = ""
    for (i = ($1 ~ /^[0-9]+:[0-9]+:[0-9]+$/) ? 3 : 2; i <= NF; i++) line = line (line == "" ? "" : " ") $i
    if (line == want) found = 1
  } END { exit !found }' "${LOG}"
}

# check COMM RET PROTO OPTS IF PORT ADDR fails unless bindsnoop printed that line.
check() {
  reported "$@" || fail "no line '$*'"
}

# check_not COMM RET PROTO OPTS IF PORT ADDR fails if bindsnoop printed that line.
check_not() {
  if reported "$@"; then
    fail "a line '$*'"
  fi
}

loopback

run_bindsnoop
binds 40401
sleep 0.5
stop "${PID}"
check python3 0 TCP ...Rr 0 40401 127.0.0.1
check python3 0 UDP FTN.. 0 40402 127.0.0.1
check python3 0 TCP ..... 1 40403 ::1
check_not python3 -98 TCP ..... 0 0 0.0.0.0
pass "options, device, and addresses over IPv4 and IPv6, on $(uname -r)"

run_bindsnoop --failed --timestamp
binds 40411
sleep 0.5
stop "${PID}"
check python3 -98 TCP ..... 0 0 0.0.0.0
grep -Eq '^[0-9]{2}:[0-9]{2}:[0-9]{2} ' "${LOG}" || fail "no line with a time, with --timestamp"
pass "--failed: $(grep -m1 -- ' -98 ' "${LOG}")"

run_bindsnoop --ports 40422,40431
binds 40421
sleep 0.5
stop "${PID}"
check python3 0 UDP FTN.. 0 40422 127.0.0.1
check_not python3 0 TCP ...Rr 0 40421 127.0.0.1
check_not python3 0 TCP ..... 1 40423 ::1
pass "--ports: only port 40422"

# The binder stops itself until bindsnoop traces it.
start binder sh -c 'kill -STOP $$; exec python3 -c "import socket; socket.socket().bind((\"127.0.0.1\", 40441))"'
BINDER=${PID}
ready "${BINDER}" stopped "${BINDER}"
run_bindsnoop --pid "${BINDER}"
kill -CONT "${BINDER}"
wait "${BINDER}" || fail "the binder exited with status $?"
bind_tcp 40442
sleep 0.5
stop "${PID}"
check python3 0 TCP ..... 0 40441 127.0.0.1
check_not python3 0 TCP ..... 0 40442 127.0.0.1
pass "--pid: only the bind of pid ${BINDER}"

CGROUP="$(cgroup2)/tinybpf-bindsnoop"
mkdir "${CGROUP}"
run_bindsnoop --cgroup "${CGROUP}"
sh -c 'echo $$ >"$0/cgroup.procs"; exec python3 -c "import socket; socket.socket().bind((\"127.0.0.1\", 40451))"' \
  "${CGROUP}"
bind_tcp 40452
sleep 0.5
stop "${PID}"
check python3 0 TCP ..... 0 40451 127.0.0.1
check_not python3 0 TCP ..... 0 40452 127.0.0.1
pass "--cgroup: only the bind in ${CGROUP}"

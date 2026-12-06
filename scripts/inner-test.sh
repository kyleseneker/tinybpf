#!/usr/bin/env bash
# Guest-side BPF program load test, executed inside a virtme-ng VM.
#
# Usage: inner-test.sh <bpf-object> [bpftool-path] [tracer-path] [check ...]
#        inner-test.sh --args-file <file>
#
# With --args-file, the arguments are read from the file, one per line, so the
# guest's kernel command line, which carries the command, stays within its
# 2048-byte limit however many checks there are.
#
# With a tracer (the bootstrap example's binary), also checks that the CO-RE
# reads return real data for processes whose pid, parent pid, filename, and
# exit code are known. Each further check is one of:
#
#   unlink:<binary>:<object>          the kprobe or fentry example must report
#                                     the pid, filename, and result of a known
#                                     unlink in the trace pipe
#   profile:<binary>:<object>:<burn>  the profile example must sample the burn
#                                     command and symbolize its busy function
#   minimal:<binary>:<object>         the minimal example must print to the trace
#                                     pipe for its own pid and no other
#   attach-types:<binary>:<object>    each of the attach-types example's six
#                                     programs must report a known exec
#   tc:<binary>:<object>              the tc example must report the total
#                                     length and TTL of a loopback ping
#   xdp:<binary>:<object>             the xdp example must count the requests
#                                     and replies of loopback pings
#   cgroup_skb:<binary>:<object>      the cgroup_skb example's packet count must
#                                     grow by at least the pings sent
#   sockfilter:<binary>:<object>      the sockfilter example must report a UDP
#                                     datagram between known loopback ports
#   lsm:<binary>:<object>             with the lsm example running, bpf() must
#                                     fail with EPERM, and work after it exits
#   sched_ext:<binary>:<object>       where the kernel has sched_ext, the
#                                     example's scheduler must be enabled while
#                                     it runs and disabled after; elsewhere it
#                                     must report that the kernel lacks it
#   sched_ext_counter:<binary>:<object>
#                                     the same, and the scheduler's running
#                                     operation must count tasks with a pid
#   off_cpu:<binary>:<object>         the off_cpu example must report known
#                                     waits of a process and the children it
#                                     forks; before 5.11, which has no task
#                                     storage, it must fail to create its map
#   flows:<binary>:<object>:<send>    the flows example must count a UDP flow
#                                     the send command sends from several CPUs
#                                     at once, with no packet counted twice
#                                     and almost none lost
#   rdns:<binary>:<object>:<respond>  the rdns example must print the host and
#                                     addresses of DNS responses the respond
#                                     command sends over IPv4 and IPv6, and
#                                     not those of a DNS query
set -euo pipefail

if [[ "${1:-}" == "--args-file" ]]; then
  mapfile -t ARGS < "${2:?--args-file needs a file}"
  set -- "${ARGS[@]}"
fi

OBJ="${1:?Usage: $0 <bpf-object> [bpftool-path] [tracer-path] [check ...]}"
BPFTOOL="${2:-bpftool}"
TRACER="${3:-}"
CHECKS=("${@:4}")

cleanup() { rm -f "${PIN}" 2>/dev/null || true; }

PIN="/sys/fs/bpf/tinybpf_core_test"
trap cleanup EXIT

echo "  guest: kernel $(uname -r)"
echo "  guest: loading ${OBJ}..."

if [[ ! -x "${BPFTOOL}" ]] && ! command -v "${BPFTOOL}" >/dev/null 2>&1; then
  echo "  guest: FAIL — bpftool not available (tried: ${BPFTOOL})"
  exit 1
fi

if "${BPFTOOL}" prog load "${OBJ}" "${PIN}" 2>&1; then
  echo "  guest: PASS — CO-RE program loaded successfully"
  "${BPFTOOL}" prog show pinned "${PIN}" || true
else
  echo "  guest: FAIL — CO-RE program rejected by verifier"
  exit 1
fi

# check_tracer checks the bootstrap tracer's events for processes with known pids, parent, filename, and exit code.
check_tracer() {
  local log
  log="$(mktemp)"
  "${TRACER}" --object "${OBJ}" > "${log}" 2>&1 &
  local tracer_pid=$!
  for _ in $(seq 1 100); do
    grep -q "EVENT" "${log}" && break
    kill -0 "${tracer_pid}" 2>/dev/null || break
    sleep 0.1
  done

  # exec keeps the shell's pid, so the events must report exactly these pids, with this script as parent.
  sh -c 'echo $$ > "$1"; exec /bin/sleep 0.5' sh "${PID_FILE}"
  local sleep_pid exit3_pid
  sleep_pid="$(cat "${PID_FILE}")"
  sh -c 'echo $$ > "$1"; exit 3' sh "${PID_FILE}" || true
  exit3_pid="$(cat "${PID_FILE}")"
  sleep 1
  kill "${tracer_pid}" 2>/dev/null || true
  wait "${tracer_pid}" 2>/dev/null || true

  check "${log}" "EXEC +sleep +${sleep_pid} +$$ +/bin/sleep$" "exec of pid ${sleep_pid}: parent $$, filename /bin/sleep"
  check "${log}" "EXIT +sleep +${sleep_pid} +$$ +\[0\]" "exit of pid ${sleep_pid} with code 0"
  check "${log}" "EXIT +sh +${exit3_pid} +$$ +\[3\]" "exit of pid ${exit3_pid} with code 3"
}

# check_unlink_tracer runs an unlink tracer (binary:object) and checks the trace pipe for a known unlink's entry and exit.
check_unlink_tracer() {
  local bin="${1%%:*}" obj="${1#*:}" log trace target unlink_pid
  log="$(mktemp)"
  trace="$(mktemp)"
  "${bin}" --object "${obj}" > "${log}" 2>&1 &
  local bin_pid=$!
  cat "${TRACE_PIPE}" > "${trace}" &
  local cat_pid=$!
  for _ in $(seq 1 100); do
    grep -q "Successfully started" "${log}" && break
    kill -0 "${bin_pid}" 2>/dev/null || break
    sleep 0.1
  done

  target="$(mktemp)"
  sh -c 'echo $$ > "$1"; exec unlink "$2"' sh "${PID_FILE}" "${target}"
  unlink_pid="$(cat "${PID_FILE}")"
  sleep 1
  kill "${bin_pid}" "${cat_pid}" 2>/dev/null || true
  wait "${bin_pid}" "${cat_pid}" 2>/dev/null || true
  cat "${log}" >> "${trace}"

  check "${trace}" "pid = ${unlink_pid}, filename = ${target}$" "$(basename "${bin}"): entry for the unlink of ${target} by pid ${unlink_pid}"
  check "${trace}" "pid = ${unlink_pid}, (.*, )?ret = 0$" "$(basename "${bin}"): exit with ret 0 for pid ${unlink_pid}"
}

# check_profile runs the profile example (binary:object:burn) and checks that it samples the burn command's busy
# function, symbolized, in its user stack.
check_profile() {
  local bin obj burn log burn_pid
  IFS=: read -r bin obj burn <<< "$1"
  log="$(mktemp)"
  "${bin}" --object "${obj}" --sw-event -f 49 > "${log}" 2>&1 &
  local bin_pid=$!
  for _ in $(seq 1 100); do
    grep -q "^COMM: " "${log}" && break
    kill -0 "${bin_pid}" 2>/dev/null || break
    sleep 0.1
  done
  "${burn}" --for 2s > /dev/null &
  burn_pid=$!
  wait "${burn_pid}"
  sleep 0.5
  kill "${bin_pid}" 2>/dev/null || true
  wait "${bin_pid}" 2>/dev/null || true

  check "${log}" "^COMM: burn \\(pid=${burn_pid}\\)" "profile: sampled burn (pid ${burn_pid})"
  check "${log}" " main\\.burnCPU @ 0x" "profile: symbolized main.burnCPU in a user stack"
}

# check_minimal runs the minimal example (binary:object) and checks the trace pipe for its lines, which must name its
# pid and no other.
check_minimal() {
  local bin="${1%%:*}" obj="${1#*:}" log trace result
  log="$(mktemp)"
  trace="$(mktemp)"
  result="$(mktemp)"
  cat "${TRACE_PIPE}" > "${trace}" &
  local cat_pid=$!
  # Some 7.0 kernels run sys_enter tracepoint programs only on CPU 0 (LP#2170225).
  taskset -c 0 "${bin}" --object "${obj}" > "${log}" 2>&1 &
  local bin_pid=$!
  for _ in $(seq 1 100); do
    grep -q "Successfully started" "${log}" && break
    kill -0 "${bin_pid}" 2>/dev/null || break
    sleep 0.1
  done
  sleep 3
  kill "${bin_pid}" "${cat_pid}" 2>/dev/null || true
  wait "${bin_pid}" "${cat_pid}" 2>/dev/null || true
  grep "BPF triggered from PID" "${trace}" | sed "s/.*BPF triggered from PID \([0-9]*\)\./pid \1/" | sort | uniq -c > "${result}"
  cat "${log}" >> "${result}"

  check "${result}" "^ *[0-9]+ pid ${bin_pid}$" "minimal: printed for its own pid"
  if grep -E "^ *[0-9]+ pid " "${result}" | grep -vq " pid ${bin_pid}$"; then
    echo "  guest: FAIL — minimal: printed for another pid; output:"
    sed 's/^/    guest-event: /' "${result}" | tail -20
    exit 1
  fi
  echo "  guest: PASS — minimal: printed for no other pid"
}

# check_attach_types runs the attach-types example (binary:object) and checks that each of its six programs reports
# an exec of /bin/true whose pid is known.
check_attach_types() {
  local bin="${1%%:*}" obj="${1#*:}" log pid_file pid msg
  log="$(mktemp)"
  pid_file="$(mktemp)"
  "${bin}" --object "${obj}" > "${log}" 2>&1 &
  local bin_pid=$!
  for _ in $(seq 1 100); do
    [[ "$(grep -c '^processed [0-9]* insns' "${log}")" -ge 6 ]] && break
    kill -0 "${bin_pid}" 2>/dev/null || break
    sleep 0.1
  done
  # Some 7.0 kernels run sys_enter tracepoint programs only on CPU 0 (LP#2170225).
  taskset -c 0 sh -c 'echo $$ > "$1"; exec /bin/true' sh "${pid_file}"
  pid="$(cat "${pid_file}")"
  sleep 1
  kill "${bin_pid}" 2>/dev/null || true
  wait "${bin_pid}" 2>/dev/null || true

  for msg in sys_execve kprobe_exec fentry_exec tp_execve tp_btf_exec raw_tp_exec; do
    check "${log}" "^${pid} +0 +[^ ]+ +/bin/true +${msg}$" "attach-types: ${msg} reported a known exec"
  done
}

# check_tc runs the tc example (binary:object) and checks the trace pipe for a loopback ping's total length and TTL.
check_tc() {
  local bin="${1%%:*}" obj="${1#*:}" log trace
  log="$(mktemp)"
  trace="$(mktemp)"
  ip link set dev lo up 2>/dev/null || true
  cat "${TRACE_PIPE}" > "${trace}" &
  local cat_pid=$!
  "${bin}" --object "${obj}" > "${log}" 2>&1 &
  local bin_pid=$!
  for _ in $(seq 1 100); do
    grep -q "Successfully started" "${log}" && break
    kill -0 "${bin_pid}" 2>/dev/null || break
    sleep 0.1
  done
  ping -c 3 -i 0.2 -W 1 127.0.0.1 > /dev/null || true
  sleep 1
  kill "${bin_pid}" "${cat_pid}" 2>/dev/null || true
  wait "${bin_pid}" "${cat_pid}" 2>/dev/null || true
  cat "${log}" >> "${trace}"

  check "${trace}" "Got IP packet: tot_len: 84, ttl: 64$" "tc: total length and TTL of a loopback ping"
}

# check_xdp runs the xdp example (binary:object) on lo and checks that it counts the requests and replies of three
# loopback pings.
check_xdp() {
  local bin="${1%%:*}" obj="${1#*:}" log
  log="$(mktemp)"
  ip link set dev lo up 2>/dev/null || true
  "${bin}" --object "${obj}" lo > "${log}" 2>&1 &
  local bin_pid=$!
  for _ in $(seq 1 100); do
    grep -q "Attached XDP program" "${log}" && break
    kill -0 "${bin_pid}" 2>/dev/null || break
    sleep 0.1
  done
  ping -c 3 -i 0.2 -W 1 127.0.0.1 > /dev/null || true
  sleep 1.5
  kill "${bin_pid}" 2>/dev/null || true
  wait "${bin_pid}" 2>/dev/null || true

  check "${log}" "^[[:space:]]+127\\.0\\.0\\.1 => ([6-9]|[1-9][0-9]+)$" "xdp: counted the requests and replies of 3 loopback pings"
}

# check_cgroup_skb runs the cgroup_skb example (binary:object) on the cgroup v2 root and checks that its packet count
# grows by at least five pings' echo requests.
check_cgroup_skb() {
  local bin="${1%%:*}" obj="${1#*:}" log result before after
  log="$(mktemp)"
  result="$(mktemp)"
  if ! awk '$3 == "cgroup2" { found = 1 } END { exit !found }' /proc/mounts; then
    mount -t cgroup2 none /sys/fs/cgroup
  fi
  ip link set dev lo up 2>/dev/null || true
  "${bin}" --object "${obj}" > "${log}" 2>&1 &
  local bin_pid=$!
  for _ in $(seq 1 100); do
    grep -q "number of packets: " "${log}" && break
    kill -0 "${bin_pid}" 2>/dev/null || break
    sleep 0.1
  done
  before="$(grep -oE 'number of packets: [0-9]+' "${log}" | tail -1 | awk '{print $4}')"
  ping -c 5 -i 0.2 -W 1 127.0.0.1 > /dev/null || true
  sleep 1.5
  after="$(grep -oE 'number of packets: [0-9]+' "${log}" | tail -1 | awk '{print $4}')"
  kill "${bin_pid}" 2>/dev/null || true
  wait "${bin_pid}" 2>/dev/null || true
  echo "grew by $(( ${after:-0} - ${before:-0} )) (from ${before:-none} to ${after:-none})" > "${result}"
  cat "${log}" >> "${result}"

  check "${result}" "^grew by ([5-9]|[1-9][0-9]+) \\(from [0-9]+ " "cgroup_skb: counted the echo requests of 5 loopback pings"
}

# check_sockfilter runs the sockfilter example (binary:object) and checks its report of a UDP datagram between known
# loopback ports.
check_sockfilter() {
  local bin="${1%%:*}" obj="${1#*:}" log
  log="$(mktemp)"
  ip link set dev lo up 2>/dev/null || true
  "${bin}" --object "${obj}" -i lo > "${log}" 2>&1 &
  local bin_pid=$!
  for _ in $(seq 1 50); do
    kill -0 "${bin_pid}" 2>/dev/null || break
    python3 -c 'import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 40001))
s.sendto(b"tinybpf", ("127.0.0.1", 40002))'
    grep -q "UDP.127.0.0.1:40001(src) -> 127.0.0.1:40002(dst)" "${log}" && break
    sleep 0.1
  done
  kill "${bin_pid}" 2>/dev/null || true
  wait "${bin_pid}" 2>/dev/null || true

  check "${log}" "^interface: lo.protocol: UDP.127\\.0\\.0\\.1:40001\\(src\\) -> 127\\.0\\.0\\.1:40002\\(dst\\)$" "sockfilter: a UDP datagram between loopback ports"
}

# check_off_cpu runs the off_cpu example (binary:object) on a workload that waits one second for a child that sleeps,
# then for five children that sleep 50ms, and checks the samples of the long waits and the totals of the short ones.
# Kernels before 5.11 have no task storage, so there it must fail to create its tstamp map.
check_off_cpu() {
  local bin="${1%%:*}" obj="${1#*:}" log result work bin_pid major minor
  log="$(mktemp)"
  result="$(mktemp)"
  IFS=. read -r major minor _ <<< "$(uname -r)"
  if (( major * 100 + minor < 511 )); then
    "${bin}" --object "${obj}" > "${log}" 2>&1 || true
    check "${log}" "map tstamp: map create" "off_cpu: fails to create its task storage map on a kernel without task storage"
    return
  fi
  # The workload stops itself until off_cpu is recording it.
  sh -c 'kill -STOP $$; sleep 1; for i in 1 2 3 4 5; do sleep 0.05; done' &
  work=$!
  for _ in $(seq 1 50); do
    [[ "$(ps -o stat= -p "${work}" 2>/dev/null)" == T* ]] && break
    sleep 0.1
  done
  "${bin}" --object "${obj}" -p "${work}" -t 300 > "${log}" 2>&1 &
  bin_pid=$!
  for _ in $(seq 1 100); do
    grep -q "^TIME" "${log}" && break
    kill -0 "${bin_pid}" 2>/dev/null || break
    sleep 0.1
  done
  kill -CONT "${work}"
  wait "${work}" || true
  sleep 0.2
  kill -INT "${bin_pid}" 2>/dev/null || true
  wait "${bin_pid}" 2>/dev/null || true

  # Samples: TIME TGID PID OFF-CPU(ms) FRAMES. Totals: TGID PID STATE OFF-CPU(ms) FRAMES.
  awk -v w="${work}" '
    $1 ~ /^[0-9]+:[0-9]+:[0-9]+$/ && $2 == w && $3 == w && $4 >= 950 && $5 >= 1 { print "workload sample" }
    $1 ~ /^[0-9]+:[0-9]+:[0-9]+$/ && $2 != w && $4 >= 950 { print "child sample" }
    $1 ~ /^[0-9]+$/ && NF == 5 && $1 == w && $3 == "S" && $4 >= 200 { print "workload total" }
    $1 ~ /^[0-9]+$/ && NF == 5 && $1 != w && $3 == "S" && $4 >= 45 { children++ }
    END { print "child totals " children + 0 }' "${log}" > "${result}"
  cat "${log}" >> "${result}"
  check "${result}" "^workload sample$" "off_cpu: a sample of at least 950ms, with a user stack, for the workload's one-second wait"
  check "${result}" "^child sample$" "off_cpu: a sample of at least 950ms for the forked child that slept one second"
  check "${result}" "^workload total$" "off_cpu: a total of at least 200ms for the workload's five 50ms waits"
  check "${result}" "^child totals ([5-9]|[1-9][0-9]+)$" "off_cpu: totals of at least 45ms for the five forked children that slept 50ms"
}

# check_flows runs the flows example (binary:object:send) on lo's egress, reading its flow map every 50ms, while send
# sends one UDP flow from several CPUs at once, and checks that the CPUs raced to insert the flow, and that flows
# counted no packet twice and lost no more than OBI's test allows.
check_flows() {
  local bin obj send log sent result
  IFS=: read -r bin obj send <<< "$1"
  log="$(mktemp)"
  sent="$(mktemp)"
  result="$(mktemp)"
  ip link set dev lo up 2>/dev/null || true
  "${bin}" --object "${obj}" -direction egress -i 50ms > "${log}" 2>&1 &
  local bin_pid=$!
  for _ in $(seq 1 100); do
    grep -q "^TIME" "${log}" && break
    kill -0 "${bin_pid}" 2>/dev/null || break
    sleep 0.1
  done
  "${send}" -for 3s > "${sent}" 2>&1 || true
  sleep 0.2
  kill -INT "${bin_pid}" 2>/dev/null || true
  wait "${bin_pid}" 2>/dev/null || true

  # send: sent N packets of S bytes from C CPUs: SRC -> DST. flows: TIME PROTO SRC DST DIR INIT PACKETS BYTES FLAGS.
  awk 'FNR == NR { if ($1 == "sent") { n = $2; size = $5; cpus = $8; src = $10; dst = $12 }; next }
    $2 == "UDP" && $3 == src && $4 == dst { p += $7; b += $8 }
    $1 == "packets:" { collisions = $6 }
    END {
      if (cpus >= 2) print "cpus"
      if (collisions > 0) print "collisions"
      if (n > 0 && p <= n && p >= n * 0.995) print "packets"
      if (n > 0 && b <= n * size && b >= n * size * 0.995) print "bytes"
      printf "%d CPUs sent %d packets; counted %d packets, %d bytes; %d collisions\n", cpus, n, p, b, collisions
    }' "${sent}" "${log}" > "${result}"
  cat "${sent}" "${log}" >> "${result}"
  check "${result}" "^cpus$" "flows: send ran on at least 2 CPUs"
  check "${result}" "^collisions$" "flows: packets lost the race to insert their flow"
  check "${result}" "^packets$" "flows: counted the packets sent, none twice and at most 0.5% lost"
  check "${result}" "^bytes$" "flows: counted the bytes sent, none twice and at most 0.5% lost"
}

# check_rdns runs the rdns example (binary:object:respond) on lo while respond sends a DNS query and DNS responses over
# IPv4 and IPv6 from port 53, and checks that rdns printed the host and addresses of each response, which only the
# program its XDP program tail calls sends, and not those of the query.
check_rdns() {
  local bin obj respond log result
  IFS=: read -r bin obj respond <<< "$1"
  log="$(mktemp)"
  result="$(mktemp)"
  ip link set dev lo up 2>/dev/null || true
  "${bin}" --object "${obj}" -iface lo > "${log}" 2>&1 &
  local bin_pid=$!
  for _ in $(seq 1 100); do
    grep -q "^TIME" "${log}" && break
    kill -0 "${bin_pid}" 2>/dev/null || break
    sleep 0.1
  done
  {
    "${respond}" -query -name query.tinybpf.test -a 192.0.2.9 -to 127.0.0.1:5353
    "${respond}" -name v4.tinybpf.test -a 192.0.2.1,192.0.2.2 -to 127.0.0.1:5353
    "${respond}" -name v6.tinybpf.test -a 192.0.2.3 -to '[::1]:5353'
  } > "${result}" 2>&1 || true
  sleep 0.5
  kill "${bin_pid}" 2>/dev/null || true
  wait "${bin_pid}" 2>/dev/null || true

  grep -q "query.tinybpf.test" "${log}" || echo "no query" >> "${result}"
  cat "${log}" >> "${result}"
  check "${result}" " v4\\.tinybpf\\.test +192\\.0\\.2\\.1,192\\.0\\.2\\.2$" "rdns: printed a DNS response over IPv4"
  check "${result}" " v6\\.tinybpf\\.test +192\\.0\\.2\\.3$" "rdns: printed a DNS response over IPv6"
  check "${result}" "^no query$" "rdns: did not print a DNS query"
}

# check_lsm runs the lsm example (binary:object) and checks that bpf() fails with EPERM while it runs and works after.
check_lsm() {
  local bin="${1%%:*}" obj="${1#*:}" log errnos
  log="$(mktemp)"
  errnos="$(mktemp)"
  "${bin}" --object "${obj}" > "${log}" 2>&1 &
  local bin_pid=$!
  for _ in $(seq 1 100); do
    grep -q "Successfully started" "${log}" && break
    kill -0 "${bin_pid}" 2>/dev/null || break
    sleep 0.1
  done
  echo "while running: $(bpf_errno)" >> "${errnos}"
  kill "${bin_pid}" 2>/dev/null || true
  wait "${bin_pid}" 2>/dev/null || true
  echo "after exiting: $(bpf_errno)" >> "${errnos}"
  cat "${log}" >> "${errnos}"

  check "${errnos}" "^while running: 1$" "lsm: bpf() fails with EPERM while it runs"
  check "${errnos}" "^after exiting: (0|2)$" "lsm: bpf() works after it exits"
}

# check_sched_ext runs a sched_ext example (binary:object) whose scheduler is named $2 (sched_ext's minimal by
# default). Where the kernel has sched_ext (6.12+), the scheduler must be enabled, by name, while it runs and
# disabled after; elsewhere the example must fail to find the kernel's struct sched_ext_ops. With $3, the example's
# output must also match it.
check_sched_ext() {
  local bin="${1%%:*}" obj="${1#*:}" name="${2:-minimal}" output="${3:-}" log result scx=/sys/kernel/sched_ext
  log="$(mktemp)"
  result="$(mktemp)"
  if [[ ! -r "${scx}/state" ]]; then
    "${bin}" --object "${obj}" > "${log}" 2>&1 || true
    check "${log}" "bpf_struct_ops_sched_ext_ops\" doesn't exist in kernel" "${name}: reports that the kernel has no sched_ext"
    return
  fi
  "${bin}" --object "${obj}" > "${log}" 2>&1 &
  local bin_pid=$!
  for _ in $(seq 1 100); do
    [[ "$(cat "${scx}/state")" == "enabled" ]] && break
    kill -0 "${bin_pid}" 2>/dev/null || break
    sleep 0.1
  done
  echo "while running: $(cat "${scx}/state") $(cat "${scx}/root/ops" 2>/dev/null)" >> "${result}"
  [[ -n "${output}" ]] && sleep 2.5
  kill "${bin_pid}" 2>/dev/null || true
  wait "${bin_pid}" 2>/dev/null || true
  for _ in $(seq 1 50); do
    [[ "$(cat "${scx}/state")" == "disabled" ]] && break
    sleep 0.1
  done
  echo "after exiting: $(cat "${scx}/state")" >> "${result}"
  cat "${log}" >> "${result}"

  check "${result}" "^while running: enabled ${name}$" "${name}: the scheduler is enabled while it runs"
  check "${result}" "^after exiting: disabled$" "${name}: the scheduler is disabled after it exits"
  if [[ -n "${output}" ]]; then
    check "${result}" "${output}" "${name}: the scheduler's operation ran"
  fi
}

# bpf_errno prints the errno of a bpf(BPF_PROG_GET_NEXT_ID) call, or 0 when it succeeds.
bpf_errno() {
  python3 -c 'import ctypes, platform
nr = {"x86_64": 321, "aarch64": 280}[platform.machine()]
libc = ctypes.CDLL(None, use_errno=True)
attr = ctypes.create_string_buffer(128)
print(0 if libc.syscall(nr, 11, attr, 128) >= 0 else ctypes.get_errno())'
}

# check fails the test unless the file matches the pattern.
check() {
  if grep -Eq "$2" "$1"; then
    echo "  guest: PASS — $3"
  else
    echo "  guest: FAIL — $3; output:"
    grep -v '^\s*$' "$1" | sed 's/^/    guest-event: /' | tail -20
    exit 1
  fi
}

PID_FILE="$(mktemp)"
if [[ -n "${TRACER}" ]]; then
  check_tracer
fi

TRACE_PIPE=/sys/kernel/tracing/trace_pipe
if [[ ! -e "${TRACE_PIPE}" ]]; then
  mount -t tracefs nodev /sys/kernel/tracing
fi
for spec in "${CHECKS[@]}"; do
  case "${spec%%:*}" in
    unlink) check_unlink_tracer "${spec#*:}" ;;
    profile) check_profile "${spec#*:}" ;;
    minimal) check_minimal "${spec#*:}" ;;
    attach-types) check_attach_types "${spec#*:}" ;;
    tc) check_tc "${spec#*:}" ;;
    xdp) check_xdp "${spec#*:}" ;;
    cgroup_skb) check_cgroup_skb "${spec#*:}" ;;
    sockfilter) check_sockfilter "${spec#*:}" ;;
    lsm) check_lsm "${spec#*:}" ;;
    sched_ext) check_sched_ext "${spec#*:}" ;;
    sched_ext_counter) check_sched_ext "${spec#*:}" counting '^tasks started running: [1-9][0-9]* \(last pid [1-9][0-9]*\)$' ;;
    off_cpu) check_off_cpu "${spec#*:}" ;;
    flows) check_flows "${spec#*:}" ;;
    rdns) check_rdns "${spec#*:}" ;;
    *) echo "  guest: FAIL — unknown check ${spec}"; exit 1 ;;
  esac
done

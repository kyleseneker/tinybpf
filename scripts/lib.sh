#!/usr/bin/env bash
# What the checks that run BPF programs and read what they report share: each example's scripts/smoke.sh,
# scaffold-smoke.sh, tutorial-smoke.sh, testing-smoke.sh, and kernel-tests.sh. Source it after set -euo pipefail.
#
# A check starts its commands with start, waits for them with ready, stops them with stop, and reads their logs in
# $WORK, calling fail, which prints the end of every log, at the first wrong one. When the check exits, the processes it
# started are killed and $WORK is removed.

# The checks read the variables this file sets.
# shellcheck disable=SC2034
REPO_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="$(mktemp -d)"
STARTED=""
CGROUPS=()

# cleanup kills the processes start started, continuing any that are stopped, and removes the cgroups cgroup made, once
# the processes in them have exited, and $WORK.
cleanup() {
  local pid dir
  for pid in ${STARTED}; do
    kill "${pid}" 2>/dev/null || true
    kill -CONT "${pid}" 2>/dev/null || true
  done
  for dir in ${CGROUPS[@]+"${CGROUPS[@]}"}; do
    eventually rmdir "${dir}" 2>/dev/null || rmdir "${dir}"
  done
  rm -rf "${WORK}"
}
trap cleanup EXIT

# need_bpf exits unless the check runs as root, which loading BPF programs needs, and mounts tracefs if it isn't:
# loaders find tracepoints there, and bpf_printk writes to its trace_pipe.
need_bpf() {
  if [[ "${EUID}" -ne 0 ]]; then
    echo "run as root: loading BPF programs needs it" >&2
    exit 1
  fi
  [[ -r /sys/kernel/tracing/trace_pipe ]] || mount -t tracefs nodev /sys/kernel/tracing
}

# example builds the example whose scripts/smoke.sh calls it, with make build, and the commands in its cmd directory
# that the check runs, and any tests of its programs, into its build directory, BUILD_DIR, and sets OBJ to its object
# there. GOOS picks the commands' system, not tinybpf's, which runs here. All are for this machine's architecture. With
# SMOKE_STEP=build it exits after building; with SMOKE_STEP=run it builds nothing, and uses what SMOKE_STEP=build built.
# Then it calls need_bpf.
example() {
  local dir cmd arch
  dir="$(cd -- "$(dirname -- "$0")/.." && pwd)"
  BUILD_DIR="${dir}/build"
  OBJ="${BUILD_DIR}/$(basename "${dir}").bpf.o"
  if [[ "${SMOKE_STEP:-}" != run ]]; then
    arch="$(go env GOHOSTARCH)"
    if [[ "${GOARCH:-${arch}}" != "${arch}" ]]; then
      echo "unset GOARCH: the example's object is for ${arch}, this machine's architecture" >&2
      exit 1
    fi
    env -u GOOS make -C "${dir}" build
    for cmd in "$@"; do
      (cd "${dir}" && CGO_ENABLED=0 go build -o "${BUILD_DIR}/${cmd}" "./cmd/${cmd}")
    done
    if compgen -G "${dir}/bpf/*_test.go" >/dev/null; then
      (cd "${dir}" && CGO_ENABLED=0 go test -c -o "${BUILD_DIR}/bpf.test" ./bpf)
    fi
  fi
  if [[ "${SMOKE_STEP:-}" == build ]]; then
    exit 0
  fi
  need_bpf
}

# program_tests runs the example's tests of its programs, bpf/*_test.go, which run them in the kernel.
program_tests() {
  (cd "${BUILD_DIR}/../bpf" && "${BUILD_DIR}/bpf.test" -test.v) >"${WORK}/bpf.test.log" 2>&1 ||
    fail "the tests of the example's programs"
}

# project NAME makes a project NAME in $WORK, as docs/tutorial.md does, and changes to its directory. It uses this
# checkout of tinybpf, or with TINYBPF_VERSION set, that published version, as a user's would.
project() {
  mkdir -p "${WORK}/$1"
  cd "${WORK}/$1" || exit
  go mod init "$1"
  if [[ -n "${TINYBPF_VERSION:-}" ]]; then
    go get -tool "github.com/kyleseneker/tinybpf/cmd/tinybpf@${TINYBPF_VERSION}"
  else
    go mod edit -require=github.com/kyleseneker/tinybpf@v0.0.0 -replace="github.com/kyleseneker/tinybpf=${REPO_ROOT}" \
      -tool=github.com/kyleseneker/tinybpf/cmd/tinybpf
    go mod tidy
  fi
  go tool tinybpf version
  go tool tinybpf init "$1"
}

# block PAGE LANG N prints the Nth (from 0) code block fenced as LANG in docs/PAGE.
block() {
  awk -v lang="$2" -v want="$3" '
    $0 == "```" lang { n++; if (n - 1 == want) { on = 1; next } }
    on && /^```$/ { exit }
    on { print }
  ' "${REPO_ROOT}/docs/$1"
}

# fail reports that the check failed, and why, prints the end of each log in $WORK, and exits.
fail() {
  local log
  echo "failed: $1" >&2
  for log in "${WORK}"/*.log; do
    [[ -s "${log}" ]] || continue
    echo "--- $(basename "${log}") ---" >&2
    grep -v '^\s*$' "${log}" | tail -20 >&2
  done
  exit 1
}

# pass reports that the check passed, and what it saw.
pass() {
  echo "passed: $1"
}

# start NAME COMMAND... runs COMMAND in the background, its output in $WORK/NAME.log, and sets PID to its pid. The log is
# emptied before start returns, so ready never reads what an earlier COMMAND wrote there.
start() {
  local name="$1"
  shift
  { "$@" & } >"${WORK}/${name}.log" 2>&1
  PID=$!
  STARTED="${STARTED} ${PID}"
}

# ready PID COMMAND... waits up to 10s for COMMAND to succeed, and fails if the process PID exits first or it never
# does.
ready() {
  local pid="$1"
  shift
  for _ in $(seq 1 100); do
    "$@" && return 0
    kill -0 "${pid}" 2>/dev/null || fail "process ${pid} exited before: $*"
    sleep 0.1
  done
  fail "not after 10s: $*"
}

# eventually COMMAND... waits up to 5s for COMMAND to succeed, and returns whether it did.
eventually() {
  for _ in $(seq 1 50); do
    "$@" && return 0
    sleep 0.1
  done
  return 1
}

# stopped PID succeeds if the process PID is stopped, as one that sent itself SIGSTOP is: if its state, the field
# after its name in /proc/PID/stat, is T.
stopped() {
  local stat
  stat="$(<"/proc/$1/stat")" || return 1
  [[ "${stat##*) }" == T* ]]
}

# stop PID [SIGNAL] sends the process PID SIGNAL, TERM by default, waits for it, and fails unless it exits 0.
stop() {
  local status=0
  kill -"${2:-TERM}" "$1"
  wait "$1" || status=$?
  if (( status != 0 )); then
    fail "process $1 exited with status ${status}"
  fi
}

# spawn COMMAND... runs COMMAND in a child of this shell, which keeps the child's pid, and sets SPAWNED to that pid.
# COMMAND's exit status is ignored.
spawn() {
  sh -c 'echo $$ >"$0"; exec "$@"' "${WORK}/spawned.pid" "$@" || true
  SPAWNED="$(cat "${WORK}/spawned.pid")"
}

# trace_pipe starts copying the trace pipe, which bpf_printk writes to, into $WORK/trace_pipe.log, and sets TRACE to
# that file.
trace_pipe() {
  start trace_pipe cat /sys/kernel/tracing/trace_pipe
  TRACE="${WORK}/trace_pipe.log"
}

# loopback brings up the loopback interface, which a VM may boot with down.
loopback() {
  ip link set dev lo up
}

# cgroup2 prints where the cgroup v2 file system is mounted, mounting it on /sys/fs/cgroup if it isn't.
cgroup2() {
  awk '$3 == "cgroup2" { print $2; found = 1; exit } END { exit !found }' /proc/mounts && return
  mount -t cgroup2 none /sys/fs/cgroup
  echo /sys/fs/cgroup
}

# cgroup DIR makes the cgroup DIR, which is removed when the check exits.
cgroup() {
  mkdir "$1"
  CGROUPS+=("$1")
}

# run_in_cgroup DIR COMMAND... runs COMMAND in the cgroup DIR.
run_in_cgroup() {
  sh -c 'echo $$ >"$0/cgroup.procs"; exec "$@"' "$@"
}

# bpftool runs a bpftool built for any kernel when there is one: Ubuntu's /usr/sbin/bpftool runs the bpftool of the
# running kernel's release, which a VM booting another kernel has none of.
bpftool() {
  local bin
  for bin in /usr/local/sbin/bpftool /usr/local/bin/bpftool; do
    if [[ -x "${bin}" ]]; then
      "${bin}" "$@"
      return
    fi
  done
  command bpftool "$@"
}

# scheduler NAME OPS [SECONDS] runs the example's command NAME, a sched_ext scheduler named OPS, and checks that the
# kernel reports it enabled while it runs, for SECONDS more if given, and disabled after it exits; its output is in
# $WORK/NAME.log. On a kernel without sched_ext (before 6.12), it checks that the command reports that, and exits.
scheduler() {
  local name="$1" ops="$2" log="${WORK}/$1.log" scx=/sys/kernel/sched_ext
  if [[ ! -r "${scx}/state" ]]; then
    if "${BUILD_DIR}/${name}" --object "${OBJ}" >"${log}" 2>&1; then
      fail "${name} ran on a kernel without sched_ext"
    fi
    grep -qF "bpf_struct_ops_sched_ext_ops\" doesn't exist in kernel" "${log}" ||
      fail "${name} did not report that the kernel has no sched_ext"
    pass "the kernel ($(uname -r)) has no sched_ext, and ${name} reported it"
    exit 0
  fi
  start "${name}" "${BUILD_DIR}/${name}" --object "${OBJ}"
  ready "${PID}" grep -qx enabled "${scx}/state"
  [[ "$(cat "${scx}/root/ops")" == "${ops}" ]] || fail "the scheduler is $(cat "${scx}/root/ops"), want ${ops}"
  sleep "${3:-0}"
  stop "${PID}"
  eventually grep -qx disabled "${scx}/state" ||
    fail "sched_ext is $(cat "${scx}/state") after ${name} exited, want disabled"
}

# kernel_before VERSION succeeds if the running kernel is older than VERSION, a major.minor version such as 5.11.
kernel_before() {
  local major minor want_major want_minor
  IFS=. read -r major minor _ <<<"$(uname -r)"
  IFS=. read -r want_major want_minor <<<"$1"
  (( major * 1000 + minor < want_major * 1000 + want_minor ))
}

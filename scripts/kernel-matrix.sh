#!/usr/bin/env bash
# CO-RE kernel matrix test for tinybpf.
#
# Boots a target kernel via virtme-ng, builds the bootstrap example, and
# checks that the verifier accepts it and that its CO-RE reads return the
# real pid, parent pid, filename, and exit code of known processes. Also runs
# the kprobe and fentry examples, which must report a known unlink, and the
# profile example, which must sample and symbolize a busy Go function, the
# minimal example, which must print only for its own pid, the attach-types example, whose six programs must each report a known exec, the tc
# example, which must report a loopback ping, the xdp example, which must count
# loopback pings, the cgroup_skb example, which must count the packets they
# send, the sockfilter example, which must report a known UDP datagram, the lsm
# example, which must deny bpf(), and the sched_ext and sched_ext_counter
# examples, which must enable their schedulers where the kernel has sched_ext,
# and whose counter must count running tasks, the off_cpu example, which
# must report known waits of a process and the children it forks, the flows
# example, which must count a UDP flow sent from several CPUs at once, and the
# rdns example, which must print DNS responses its tail-called program sends.
#
# Usage: sudo ./scripts/kernel-matrix.sh <kernel-version>
#
# Environment:
#   TINYBPF_BIN  Path to a pre-built tinybpf binary (skips rebuild).
#
# Any Ubuntu mainline build virtme-ng can fetch (e.g. 6.12.119; a bare 6.12 boots 6.12.0).
# CI runs the newest point release of every kernel.org longterm and stable series
# whose Ubuntu mainline amd64 packages are published.
# Requires: virtme-ng, qemu-system-x86_64, Go, TinyGo, LLVM tools
set -euo pipefail

KERNEL_VERSION="${1:?Usage: $0 <kernel-version>}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd)"
BUILD_DIR="${REPO_ROOT}/build/kernel-matrix/${KERNEL_VERSION}"
LOG_DIR="${BUILD_DIR}/logs"

export GOPATH="${GOPATH:-/tmp/go-kernel-matrix}"
export GOCACHE="${GOCACHE:-/tmp/go-kernel-matrix-cache}"
export HOME="${HOME:-/root}"
mkdir -p "${BUILD_DIR}" "${LOG_DIR}" "${GOPATH}" "${GOCACHE}"

die() { echo "FAIL: $1" >&2; exit 1; }

# ---------------------------------------------------------------------------
# Preflight: verify required tools are available.
# ---------------------------------------------------------------------------
preflight() {
  local missing=()
  command -v vng              >/dev/null 2>&1 || missing+=(virtme-ng)
  command -v qemu-system-x86_64 >/dev/null 2>&1 || missing+=(qemu-system-x86_64)
  command -v tinygo           >/dev/null 2>&1 || missing+=(tinygo)
  if (( ${#missing[@]} )); then
    die "missing required tools: ${missing[*]}"
  fi
}

# ---------------------------------------------------------------------------
# Normalize a kernel version string for vng (e.g. "6.12" -> "v6.12").
# Sets: RESOLVED_KERNEL
# ---------------------------------------------------------------------------
resolve_kernel() {
  if [[ "${KERNEL_VERSION}" =~ ^v ]]; then
    RESOLVED_KERNEL="${KERNEL_VERSION}"
  else
    RESOLVED_KERNEL="v${KERNEL_VERSION}"
  fi
}

# ===========================================================================
echo "============================================="
echo " tinybpf CO-RE kernel matrix"
echo " target kernel: ${KERNEL_VERSION}"
echo " host kernel:   $(uname -r)"
echo " date:          $(date -Iseconds)"
echo "============================================="
echo ""

preflight

# --- 1. Build tinybpf -------------------------------------------------------
echo "[1/4] Building tinybpf..."
BIN="${TINYBPF_BIN:-}"
if [[ -n "${BIN}" ]]; then
  echo "  using pre-built binary: ${BIN}"
else
  BIN="${BUILD_DIR}/tinybpf"
  (cd "${REPO_ROOT}" && go build -o "${BIN}" ./cmd/tinybpf) 2>&1 | tee "${LOG_DIR}/build.log"
fi

# --- 2. Build CO-RE example -------------------------------------------------
echo ""
echo "[2/4] Building the bootstrap, kprobe, fentry, profile, minimal, attach-types, tc, xdp, cgroup_skb, sockfilter, lsm, sched_ext, sched_ext_counter, off_cpu, flows, and rdns examples..."
EXAMPLE_DIR="${REPO_ROOT}/examples/bootstrap"
OBJ="${BUILD_DIR}/bootstrap.bpf.o"

(cd "${EXAMPLE_DIR}" && "${BIN}" build --verbose ./bpf) 2>&1 | tee "${LOG_DIR}/pipeline.log"
cp "${EXAMPLE_DIR}/build/bootstrap.bpf.o" "${OBJ}"
echo "  OK: produced ${OBJ}"

TRACER="${BUILD_DIR}/bootstrap"
(cd "${EXAMPLE_DIR}" && CGO_ENABLED=0 go build -o "${TRACER}" ./cmd/bootstrap)
echo "  OK: built tracer ${TRACER}"

CHECKS=()
for name in kprobe fentry; do
  (cd "${REPO_ROOT}/examples/${name}" && "${BIN}" build ./bpf) >> "${LOG_DIR}/pipeline.log" 2>&1
  cp "${REPO_ROOT}/examples/${name}/build/${name}.bpf.o" "${BUILD_DIR}/${name}.bpf.o"
  (cd "${REPO_ROOT}/examples/${name}" && CGO_ENABLED=0 go build -o "${BUILD_DIR}/${name}" "./cmd/${name}")
  CHECKS+=("unlink:${BUILD_DIR}/${name}:${BUILD_DIR}/${name}.bpf.o")
  echo "  OK: built ${name} example"
done

PROFILE_DIR="${REPO_ROOT}/examples/profile"
(cd "${PROFILE_DIR}" && "${BIN}" build ./bpf) >> "${LOG_DIR}/pipeline.log" 2>&1
cp "${PROFILE_DIR}/build/profile.bpf.o" "${BUILD_DIR}/profile.bpf.o"
(cd "${PROFILE_DIR}" && CGO_ENABLED=0 go build -o "${BUILD_DIR}/profile" ./cmd/profile && CGO_ENABLED=0 go build -o "${BUILD_DIR}/burn" ./cmd/burn)
CHECKS+=("profile:${BUILD_DIR}/profile:${BUILD_DIR}/profile.bpf.o:${BUILD_DIR}/burn")
echo "  OK: built profile example"

FLOWS_DIR="${REPO_ROOT}/examples/flows"
(cd "${FLOWS_DIR}" && "${BIN}" build ./bpf) >> "${LOG_DIR}/pipeline.log" 2>&1
cp "${FLOWS_DIR}/build/flows.bpf.o" "${BUILD_DIR}/flows.bpf.o"
(cd "${FLOWS_DIR}" && CGO_ENABLED=0 go build -o "${BUILD_DIR}/flows" ./cmd/flows && CGO_ENABLED=0 go build -o "${BUILD_DIR}/send" ./cmd/send)
CHECKS+=("flows:${BUILD_DIR}/flows:${BUILD_DIR}/flows.bpf.o:${BUILD_DIR}/send")
echo "  OK: built flows example"

RDNS_DIR="${REPO_ROOT}/examples/rdns"
(cd "${RDNS_DIR}" && "${BIN}" build ./bpf) >> "${LOG_DIR}/pipeline.log" 2>&1
cp "${RDNS_DIR}/build/rdns.bpf.o" "${BUILD_DIR}/rdns.bpf.o"
(cd "${RDNS_DIR}" && CGO_ENABLED=0 go build -o "${BUILD_DIR}/rdns" ./cmd/rdns && CGO_ENABLED=0 go build -o "${BUILD_DIR}/respond" ./cmd/respond)
CHECKS+=("rdns:${BUILD_DIR}/rdns:${BUILD_DIR}/rdns.bpf.o:${BUILD_DIR}/respond")
echo "  OK: built rdns example"

for name in minimal attach-types tc xdp cgroup_skb sockfilter lsm sched_ext sched_ext_counter off_cpu; do
  (cd "${REPO_ROOT}/examples/${name}" && "${BIN}" build ./bpf) >> "${LOG_DIR}/pipeline.log" 2>&1
  cp "${REPO_ROOT}/examples/${name}/build/${name}.bpf.o" "${BUILD_DIR}/${name}.bpf.o"
  (cd "${REPO_ROOT}/examples/${name}" && CGO_ENABLED=0 go build -o "${BUILD_DIR}/${name}" "./cmd/${name}")
  CHECKS+=("${name}:${BUILD_DIR}/${name}:${BUILD_DIR}/${name}.bpf.o")
  echo "  OK: built ${name} example"
done

# --- 3. Boot kernel and load program ----------------------------------------
echo ""
echo "[3/4] Booting kernel ${KERNEL_VERSION} via virtme-ng..."

resolve_kernel
echo "  kernel tag: ${RESOLVED_KERNEL}"

# Prefer a standalone bpftool (e.g. built from source at /usr/local/sbin)
# over Ubuntu's /usr/sbin/bpftool wrapper, which dispatches via uname -r
# and breaks inside guests running a different kernel.
BPFTOOL=""
for p in /usr/local/sbin/bpftool /usr/local/bin/bpftool; do
  [[ -x "${p}" ]] && BPFTOOL="${p}" && break
done
if [[ -z "${BPFTOOL}" ]]; then
  BPFTOOL="$(command -v bpftool 2>/dev/null || true)"
fi
if [[ -n "${BPFTOOL}" ]]; then
  echo "  bpftool: ${BPFTOOL}"
else
  echo "  WARNING: bpftool not found on host"
fi

# Capture vng's exit code without letting set -e abort before the summary.
# --verbose keeps the guest console in the log so boot failures are diagnosable.
# vng downloads the kernel from kernel.ubuntu.com; a network error there is retried, not reported as a test failure.
# A guest that hangs is stopped after GUEST_TIMEOUT, well before the job's timeout, so its console is still printed.
GUEST_TIMEOUT="${GUEST_TIMEOUT:-10m}"
# vng passes the guest's command on the kernel command line, and a command line
# longer than 2048 bytes panics the kernel at boot, so the arguments go in a file
# the guest reads.
ARGS_FILE="${BUILD_DIR}/inner-test.args"
printf '%s\n' "${OBJ}" "${BPFTOOL}" "${TRACER}" "${CHECKS[@]}" > "${ARGS_FILE}"
set +e
for attempt in 1 2 3; do
  # The BPF LSM is active only when the lsm= boot parameter lists it; the lsm example needs it.
  timeout "${GUEST_TIMEOUT}" vng --verbose --run "${RESOLVED_KERNEL}" --append "lsm=lockdown,capability,yama,bpf" -- \
    bash "${SCRIPT_DIR}/inner-test.sh" --args-file "${ARGS_FILE}" \
    > "${LOG_DIR}/vng.log" 2>&1
  VNG_RC=$?
  if [[ ${VNG_RC} -eq 0 ]] || ! grep -q "requests.exceptions.ConnectionError" "${LOG_DIR}/vng.log"; then
    break
  fi
  echo "  kernel download failed (attempt ${attempt}); retrying"
  sleep $((attempt * 10))
done
set -e
grep -E '^  guest:|^    guest-event:|^[0-9]+: |^libbpf:|^\s+(loaded_at|xlated|btf_id)' "${LOG_DIR}/vng.log" || true

# --- 4. Summary -------------------------------------------------------------
echo ""
echo "[4/4] Summary"
echo "============================================="
if [[ ${VNG_RC} -eq 0 ]]; then
  echo " PASS: CO-RE validated on kernel ${RESOLVED_KERNEL}"
else
  if [[ ${VNG_RC} -eq 124 ]]; then
    echo " FAIL: the guest on kernel ${RESOLVED_KERNEL} did not finish within ${GUEST_TIMEOUT}"
  else
    echo " FAIL: CO-RE validation failed on kernel ${RESOLVED_KERNEL} (vng exit ${VNG_RC})"
  fi
  echo " last 60 lines of ${LOG_DIR}/vng.log:"
  tail -n 60 "${LOG_DIR}/vng.log" | sed 's/^/   /'
  exit 1
fi
echo "============================================="

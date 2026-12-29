#!/usr/bin/env bash
# Kernel matrix test for tinybpf.
#
# Builds every example that has a smoke check and the programs in
# testdata/kernel, boots a target kernel via virtme-ng, and runs each
# example's check and each program there: scripts/smoke-examples.sh, as E2E
# runs it on the GitHub runner's kernel, and scripts/kernel-tests.sh.
#
# Usage: sudo ./scripts/kernel-matrix.sh <kernel-version>
#
# In the VM, it runs itself with --run instead of a version.
#
# Environment:
#   TINYBPF  the tinybpf the examples' Makefiles build with; by default, go tool tinybpf, built from this checkout
#
# Any Ubuntu mainline build virtme-ng can fetch (e.g. 6.12.119; a bare 6.12 boots 6.12.0).
# CI runs the newest point release of every kernel.org longterm and stable series
# whose Ubuntu mainline amd64 packages are published.
# Requires: virtme-ng, qemu-system-x86_64, Go, TinyGo, LLVM tools
set -euo pipefail

KERNEL_VERSION="${1:?Usage: $0 <kernel-version>}"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"

if [[ "${KERNEL_VERSION}" == --run ]]; then
  # Loaders read the kernel's configuration in /boot, as Ubuntu's kernels have no /proc/config.gz. vng unpacks the kernel's
  # packages, which have it, and links to the modules there, in lib/modules or, for newer kernels, usr/lib/modules.
  packages="$(readlink -f "/lib/modules/$(uname -r)")"
  packages="${packages%/lib/modules/*}"
  mount --bind "${packages%/usr}/boot" /boot
  rc=0
  bash "${SCRIPT_DIR}/smoke-examples.sh" --run || rc=1
  bash "${SCRIPT_DIR}/kernel-tests.sh" --run || rc=1
  exit "${rc}"
fi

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
echo " tinybpf kernel matrix"
echo " target kernel: ${KERNEL_VERSION}"
echo " host kernel:   $(uname -r)"
echo " date:          $(date -Iseconds)"
echo "============================================="
echo ""

preflight

# --- 1. Build the examples and the kernel tests ------------------------------
echo "[1/3] Building every example with a smoke check, and the kernel tests..."
for script in smoke-examples kernel-tests; do
  if ! "${SCRIPT_DIR}/${script}.sh" --build > "${LOG_DIR}/build-${script}.log" 2>&1; then
    tail -n 40 "${LOG_DIR}/build-${script}.log"
    die "${script}.sh --build failed; see ${LOG_DIR}/build-${script}.log"
  fi
done
echo "  OK"

# --- 2. Boot the kernel and run the checks ------------------------------------
echo ""
echo "[2/3] Booting kernel ${KERNEL_VERSION} via virtme-ng..."

resolve_kernel
echo "  kernel tag: ${RESOLVED_KERNEL}"

# Capture vng's exit code without letting set -e abort before the summary.
# --verbose keeps the guest console in the log so boot failures are diagnosable.
# vng downloads the kernel from kernel.ubuntu.com; a network error there is retried, not reported as a test failure.
# A guest that hangs is stopped after GUEST_TIMEOUT, well before the job's timeout, so its console is still printed.
GUEST_TIMEOUT="${GUEST_TIMEOUT:-10m}"
set +e
for attempt in 1 2 3; do
  # The BPF LSM is active only when the lsm= boot parameter lists it; the lsm example needs it.
  timeout "${GUEST_TIMEOUT}" vng --verbose --run "${RESOLVED_KERNEL}" --append "lsm=lockdown,capability,yama,bpf" -- \
    bash "${SCRIPT_DIR}/kernel-matrix.sh" --run \
    > "${LOG_DIR}/vng.log" 2>&1
  VNG_RC=$?
  if [[ ${VNG_RC} -eq 0 ]] || ! grep -q "requests.exceptions.ConnectionError" "${LOG_DIR}/vng.log"; then
    break
  fi
  echo "  kernel download failed (attempt ${attempt}); retrying"
  sleep $((attempt * 10))
done
set -e
grep -E '^(smoke|kernel tests)[ :]' "${LOG_DIR}/vng.log" || true

# --- 3. Summary -------------------------------------------------------------
echo ""
echo "[3/3] Summary"
echo "============================================="
if [[ ${VNG_RC} -eq 0 ]]; then
  echo " PASS: every example's smoke check and kernel test on kernel ${RESOLVED_KERNEL}"
else
  if [[ ${VNG_RC} -eq 124 ]]; then
    echo " FAIL: the guest on kernel ${RESOLVED_KERNEL} did not finish within ${GUEST_TIMEOUT}"
  else
    echo " FAIL: smoke checks or kernel tests on kernel ${RESOLVED_KERNEL} (vng exit ${VNG_RC})"
  fi
  echo " last 60 lines of ${LOG_DIR}/vng.log:"
  tail -n 60 "${LOG_DIR}/vng.log" | sed 's/^/   /'
  exit 1
fi
echo "============================================="
